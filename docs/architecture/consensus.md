# Consensus & Timing

All runtime game consensus runs on the relay mesh (`relay/src/consensus/`), never the coordinator. Every relay serving a session ingests observations so authority promotion is instant; only the current **authority** relay issues decisions.

---

## Authority & presence-driven handoff

- **Priority order:** The coordinator assigns `descriptor.authority_order` (primary home — the relay homing the most slots, ties rotated by session ID — first; fallback: ascending `RelayId`).
- **Presence tracking:** Relays exchange per-session live-player counts (`MeshPresence`) over reliable mesh uni-streams (pushed on change and reconciled on the flush cadence). A reliable stream is required because datagrams dry up at the exact moment a relay's last player leaves.
- **Election rule:** The first relay in `authority_order` still serving live players is the authority, with no coordinator round-trip for handoff.
  - A relay that has *never* reported players is assumed live (descriptors usually arrive before clients dial, so every relay independently picks the first-in-order relay instead of splitting authority).
  - Only a `0` *following* a positive count marks a relay departed. A relay whose players joined and left before a peer saw them (or at Join / Join rendezvous) emits a positive count before `0` so peers always observe the transition.
- **Promotion:** On promotion, the new authority resets its `SyncTracker`, re-arms one-shot buffer re-affirm, seeds `target_peaks` with its inherited buffer, and re-broadcasts `decided_leaves` verbatim (deriving fresh leaves for undecided non-held departures).

---

## Connection epochs (`ConnectionState`)

Per-slot QUIC counters restart on reconnect, so every authenticated client link receives an opaque random **connection epoch** derived from its challenge nonce. It rides `SlotConditions`, `SlotConnectivity`, and `SlotDeparted`.

- **Equality-only state machine:** `Up(E)` → terminal `Down(E)`. A delayed `connected=true(E)` cannot resurrect `Down(E)`; only an unseen distinct epoch `E'` may reopen the slot after a reconnect hold is claimed.
- **Unbounded tombstones:** Superseded epochs remain in `retired_connection_epochs` for the session's lifetime (there is no safe eviction cutoff under cross-channel reordering).
- **One-way upgrade:** A slot with no epoch observed accepts legacy epoch-less messages; once an epoch is seen, epoch-less messages are permanently rejected. Do not re-home an epoch-enabled session onto an older epoch-less relay.
- **Mesh & client replay:** Fresh mesh links reliably replay active `connected=true(E)` epochs (and for an undecided departed home slot, `true(E)` → `SlotDeparted(E)` → `false(E)` for drops) serialized under the registry lock. Newly connected clients receive `connected=true(E)` snapshots for all currently-up peers; `ConnectivityFence` orders them against live updates.

---

## Latency buffer (lockstep)

### Broadcast & apply horizon

The authority broadcasts buffer changes by stamping `BufferDirective { buffer_turns, apply_at_frame, decision_seq, authority_relay_id }` onto **every forwarded turn** until the session passes `apply_at_frame` (out-of-band envelope metadata, never forged into SC:R command bytes). Non-authority relays forward stamps untouched and track `decision_seq` so a promoted relay continues numbering monotonically.

- **Consensus frame:** The **slowest** per-slot validated `game_frame_count` (a hostile client inflating its own frame cannot advance it).
- **Apply frame:** `consensus_frame + max(old_buffer, new_buffer) + APPLY_HORIZON` (`APPLY_HORIZON = 3`).
- **Ordering:** Clients and relays keep the highest `(decision_seq, authority_relay_id)`.
- **Hard game ceiling (`GAME_SYNC_SAFE_BUFFER_MAX = 14`):** StarCraft validates sync commands against a 16-entry ring indexed by a 4-bit nibble with no wraparound detection. With 1-turn issue/execution skew, depth 15 aliases and drops the sender on every client; depth 14 is the zero-margin structural ceiling enforced on tenant `BufferBounds.max` and `game_safe_clamp`.

### Control law (`ControlLaw`)

Link stats (`rtt_us`, `lost_packets`, `sent_packets`) travel from each slot's home relay across the mesh via `MeshPacket.conditions` (never down to clients). Each slot's effective RTT is `eff_rtt = max(recent_32_rtt_samples) + mesh_rtt_us` (clamped at `10s` on ingress; recent max acts as a jitter-aware high-percentile stand-in).

```text
law_target = ceil(pairwise_path / turn_duration)
           + max(ceil(loss_risk / turn_duration), burst_turns)

target     = law_target + delivery_cushion + stretch_turns
```

| Term | Definition & defaults (`turn_duration = 41_666 us` at 24/s) |
|---|---|
| `pairwise_path` | `(highest_eff_rtt + second_highest_eff_rtt) / 2` (or `highest` if 1 slot). Avoids overshooting when only one player has high RTT. |
| `loss_risk` | `max_slot(max(attack_rate, memory_rate) * eff_rtt)` over a `24`-sample (~1s) attack window and `192`-sample (~8s) memory window (`MIN_LOSS_WINDOW_SENT = 8`). |
| `burst_turns` | Longest consecutive all-loss blackout run in memory, capped at `BURST_TURNS_CAP = 4`. Combined with `loss_risk` via `max` (not sum) so bursts aren't double-counted. |
| `delivery_cushion` | End-to-end ack-beacon truth (`DeliveryCursors`, pushed across mesh with `250 ms` floor): `(max_hops - 1) * 1 + min(max(0, worst_lag - 12) / 4, 3)`. Bounds client-claimed understatement inside the cap + bounds. |
| `stretch_turns` | `+1` turn (capped at 1) if any active home slot's arrival interval exceeds `turn_duration + 800 us` continuously for `5s`. Runs even if phase alignment gives up; backstops persistent sim stalls. |

- **Outage rebaselining:** Conditions samples are receive-triggered. A receive gap `>= 1s` between counter-moving samples marks a stall/outage, not flowing weather: loss windows re-anchor cleanly (`blackout_run = 0`, no burst residue), and in-flight undeclared sends are banked into 2-slot absorption pools expiring at the earlier of `24` advancing samples or `2s`. Thus a short fade is never penalized harder than a full reconnect (whose epoch reset wipes windows).
- **Raise fast, lower slow:**
  - **Raises** jump immediately with no dwell.
  - **Lowers** step down by at most `lower_step = 2` turns using `shrink_target` (adds `shrink_headroom_us = 5_208 us`, 1/8 turn, to `pairwise_path`), gated on: `all_expected_slots_have_rtt()`, `min_dwell_turns = 120` (~5s) elapsed, and the **shrink floor** (`target_peaks` max over `shrink_lookback_turns = 600` / ~25s).
  - **Edge probation (1-strike):** A raise back to or past a shrink's departed depth within `2 × lookback` (`1200` frames) burns the edge (`edge_burned = true`). The next shrink to the floor must clear a `4 × lookback` (`2400` frames, ~100s) peak-free window; the burn expires after `8 × lookback` (`4800` frames) quiet.

### Initial depth sizing

At session start (every expected slot connected), the authority stamps an optional `initial_buffer_turns` onto `SessionStart` (adopted as its own `buffer`, so the first-turn re-affirm does not clobber it back to `bounds.min`):

- **Fully observed single-relay** (all expected slots have RTT samples): uses the observed formula alone, ignoring any tenant hint.
- **Otherwise:** `max(observed, ceil(latency_hint_ms / turn_duration)) + extra_hop` (`+1` for multi-relay since pre-start conditions don't cross the mesh), clamped to `BufferBounds` and `14`.
- **Resumed sessions:** Stamp `None` so re-homing never resizes a running game.

---

## Send-phase alignment (`relay/src/consensus/phase/`)

At depth 1, uncorrelated client send phases cause rotating micro-stalls even on healthy links. Phase alignment is a **per-relay** sibling of the buffer law (never feeds the buffer law; disabled in rollback sessions; covers home slots only):

- **Measurement:** Timestamps single-new-turn client-edge arrivals (excluding catch-up bursts and mesh turns) into a per-slot unwrapped phase EWMA (`weight = 1/32`, `MIN_SAMPLES = 24`, `SAMPLE_MAX_AGE = 2s`).
- **Target & give-back:** Finds the widest circular gap among settled slots and pulls everyone toward the cluster's latest phase (delay-only, `SPAN_DEAD_BAND_US = 3 ms`, `SLOT_MIN_CHANGE_US = 1 ms`). When no slot is fenced, subtracts `min(wanted_delays)` from all slots (**give-back**) so shared link drift cannot ratchet everyone into the 1-turn ceiling.
- **Actuation:** Sends absolute `PhaseDirective { delay_us, slew_us_per_s: 2_000 }` on the client's control stream. Clients hold wire handoffs (after local game echo) and slew smoothly.
- **Structural stability guards** (lockstep production couples to peer arrivals, so correcting a stalling game chases its own wake):
  1. **Health gate:** Blocks evaluation while any active slot's inter-arrival interval deviates `> 800 us` from nominal.
  2. **Per-round change cap:** At most `8 ms` per round (`4s` slew + `8s` settle dwell); large shifts walk across gated rounds without wrap-around.
  3. **Per-slot command fence (`PhaseApplied`):** No new command for a slot until it echoes `PhaseApplied` matching `commanded_us` (releases only the sender's own fence and re-arms dwell).
  4. **Give-up latch:** `8` outside-dead-band rounds disable further phase corrections for the session (arrival tracking continues for `stretch_turns`).

---

## Rollback session clock (`relay/src/consensus/clock.rs`, `lead.rs`)

In rollback sessions, clients predict missing turns and roll back on arrival. Dynamic buffer sizing (after one-shot start re-affirm) and phase alignment turn off; instead, relays run a shared **session clock** (`STEP_DURATION_US = 42 ms`, `LOCKSTEP_START_STEPS = 24`, `STALL_SLACK_STEPS = 6`):

- **Anchor:** Turn `n` is due `42 ms` after turn `n - 1`. The starting authority anchors step `23` once the 24-step lockstep start is confirmable, backdated by the latest player's relay arrival (less half the mesh RTT floor for remote homes, capped at `4` steps = `168 ms`). Another authority anchors only after `CLOCK_ANCHOR_QUIET = 1s` without a peer copy.
- **Stopping & final deadlines:** The clock's limit (`final_through`) sits `STALL_SLACK_STEPS` (`6`) steps past the newest step confirmable for every player (e.g., at 100 gap-free turns, newest confirmable step is `99` and `final_through` is `105`). Reaching `final_through`'s deadline before the next step becomes confirmable pauses the clock; each stop `(step, pause_us)` shifts only later deadlines. Deadlines `<= final_through` are **final** and never move.
- **Lateness as it stood & `LeadReport`:** Each home relay measures first client-edge arrivals once their step is final, subtracting stop durations that occurred *after* the turn arrived so in-flight turns aren't double-counted. Every `12` measured turns (~0.5s) — and immediately when stopped time grows — the relay sends `LeadReport { through_step, median_us, p90_us, samples, pause_us }` over the last `24` turns (~1s).
- **Order-free merge:** Every relay broadcasts its whole `SessionClock` over the mesh every `250 ms` (plus on Join, first peer presence, authority change, anchor, and stop end). Merging takes the pointwise max pause at or past the local `final_through` (folding earlier peer pauses onto `final_through`) and advances `final_through`. Copies are monotonic, so late/duplicate/dual-authority copies converge without a handoff protocol.
- **Fresh replacements & re-home cutoffs:** Resumed rollback relays track per-player suffix progress (`ClockProgress`, `AHEAD_CAP = 4096`) above an accepted peer clock's confirmed baseline (`final_through - 6 + 1`). Newly re-homed links skip lead measurements for deadlines already final at activation (or at the first accepted peer copy).
- **`turns_complete`:** Stamped onto outbound relay→client `Packet`s: the minimum gap-free forwarded count across all expected slots (including observers, and departed slots until decided / final count reached; `0` omitted). A client stalled below `turns_complete` knows it is waiting on its own downlink and keeps sending; stalled above it, it holds. Late-attaching links poll for the shared `AtomicU64` every `150 ms` until found.

---

## Desync detection & eviction

### Lockstep (`0x37` checksums, `relay/src/consensus/sync/`)

- **Extraction:** Parses only the first `0x37` command per turn (ignoring observers and rollback sessions), keeping `hash16` (bytes `2..4`, ignoring fog/vision bytes), 4-bit `ring`, and `kind` (`1` for even ordinals, `2` for odd).
- **Per-origin ordering (`SyncTurns`, window `4096`):** Locks each origin on its first sync to either:
  - *Legacy:* unwraps the 4-bit ring only on repeat or `+1 mod 16`.
  - *Enhanced (`sync_generation`):* first tag must equal `ring`; later tags must be monotonic, `gen % 16 == ring`, `delta <= 14` (`GAME_SYNC_SAFE_BUFFER_MAX`), `gen != u64::MAX`. Bounded advances mark skipped ordinals as coverage for *that origin only* without inventing a vote.
- **Comparison (`SyncTracker`):** Evaluates ordinals once all required origins have coverage and the **second-furthest** origin is `(bounds.max + 2).max(8)` ordinals ahead (disabled if `bounds.max >= 32`; window `64` around second-furthest). Reports divergences up the coordinator webhook keyed by sync ordinal.
- **Attacker isolation:** Window overflow, ring/generation violations, or mode flips clear and latch **only that origin**, emitting one `SyncOrderingUnavailable` flight event; other players remain comparable. **Rollout:** deploy relays before clients emitting `sync_generation`.

### Rollback (`StateHashReport` & desync eviction)

- Clients attach `StateHashReport { step, hash }` every `STATE_HASH_INTERVAL = 8` steps (stripped before client fan-out; kept on mesh). Every relay maintains `StateHashTracker` (`STATE_HASH_DEADLINE = 5s`, `STATE_HASH_LIVE_TURNS = 96`, `STATE_HASH_WINDOW = 64`); only the authority judges verdicts (supporting out-of-order judging with `backed_majority`).
- **Actuation (`run_state_hash_watch`, `1s` sweep):**
  - *Strict majority:* excludes diverged slots and missing slots (a missing report counts against a player only once their forwarded count reaches `step + STATE_HASH_LIVE_TURNS` = `step + 96`, not merely when the `5s` deadline passes) and queues them for eviction.
  - *No majority:* marks tracker dormant and queues **every** required player for eviction.
  - Home relays mark `EvictionCause::Desync`, close links with `close_codes::DESYNC_EVICTED` (`0x0E`), broadcast `EvictSlot(slot, sync_ordinal)` across the mesh (peers record the exclusion and re-relay if new), and unpromptedly **attempt** home-side drop finalization once disconnected (falling back to a normal held drop if refused).

---

## Synced player-leaves, finalized drops & evictions

### Synced leaves & drop holds

- **Control-stream delivery:** `LeaveDirective` rides each surviving client's **reliable control stream** (`ControlFrame.leave_directive`) — **never** stamped onto turn datagrams (a dropped player stalls the turn stream). Carried across the mesh via `SlotDeparted` and `LeaveDirective`.
- **Sync coordinate:** Primarily `final_turn_count` (clean leaves on non-resumed sessions, or finalized drops with `finalized = true`). Fallback for uncounted leaves: `apply_at_frame = base + 1`, where `base` is the departing slot's `last_frame` clamped to a survivor-computed `reachable_frame` ceiling when both exist, or the unclamped `session_frame` fallback when the departing slot has no frame. If a game is underway with no framed turns yet, a counted leave commits at `apply_at_frame = 0`.
- **Drop holds (`session/drop_hold/`):** Clean leaves (`LeaveIntent`) decide immediately. Ordinary link drops and silent-slot evictions enter a hold — never auto-dropped while survivors exist — unlocked for survivor `RequestDrop` after `DROP_UNLOCK = 30s` (per-requester rate limit: burst `2`, refill `2s`). Rollback desync evictions are the deliberate exception: the home relay attempts finalization immediately on link close without waiting for `RequestDrop` or `DROP_UNLOCK` (if refused, the drop stays held like any other). Once a **started** session becomes globally empty (`presence::all_empty`), undecided holds force-decide after `ABANDONED_SESSION_TIMEOUT = 45s` (never-started sessions preserve undecided holds without arming that timer).

### Home-side finalized drops (`CAPABILITY_FINALIZED_DROP_V1`)

When `SessionDescriptor::finalized_drops` is enabled, drops do not fall back to frame-only scheduling:

1. Authority sends `FinalizeDrop { slot, connection_epoch, accepts_gapped_count: true }` to the target's home (or runs locally if strictly home).
2. Home checks prerequisites before sealing: slot is disconnected with matching `connection_epoch`, no other finalize attempt is active, `counted_leave_schedulable(slot)` holds, and **this relay held the slot's home continuously since session start** (`!rehomed_homes.contains(&slot)` — a home acquired via re-home cannot finalize a new drop count at all, even with a gap-free cursor, because it cannot prove what the dead home forwarded). If eligible, it installs a one-at-a-time `DropSeal::Reading` (blocking reconnects) and reads its forward gate (`forward_gate_reading`):
   - `Count(n)` (gap-free `0..n`) → seals `n`.
   - `Gapped { count, above }` (with `accepts_gapped_count`, up to `MAX_FORWARDED_RUNS = 1024` disjoint `SeqRun`s above the hole) → seals `count` + `above`.
   - `NeverForwarded` → seals `0` iff `home_forwarded_nothing` (strictly homed, never re-homed, never forwarded, no frame seen).
   - Otherwise lifts seal and returns `RejectedNoCursor` (fail-closed; drop stays undecided).
3. Authority checks `stale_receipt` against its own `seen` registry (rejecting if it holds any receipt `>= final_turn_count` outside `home_above`), atomically claims the hold + stamps the count, and broadcasts `LeaveDirective { finalized: true, final_turn_count }`. Unproven counts without `finalized && finalized_drops_enabled` are stripped on ingress.

### Silent-slot & lobby-violation evictions

- **Silent-slot eviction (`run_silence_watch`, `2s` tick, `--silent-slot-window-secs` default `10s`):** Closes a hung game client whose QUIC link stays alive via keepalives.
  - **Evidence:** Only relay-observed `last_forward_advance_at` per slot (sparse-cap collapses never count; reconnects never reset it; never-forwarded slots fall back to `started_at`).
  - **Complete-knowledge fail-closed rules:** Stands down completely on `resumed` sessions (`TODO(rp2-silence-rehome)`). Compares `expected_slots` (keeping decided leaves in comparison until every live slot advances past `decided_leave_at`). Any missing slot or slot without `GameStarted` (shared across mesh via `SlotStarted`) blocks the verdict. Requires the whole session quiet `>= window`, and names the unique strictly-earliest stopper (strictly homed, connected & started `>= window`).
  - **Live-link proof:** Naming emits `SlotSilent` without evicting. The link task evicts (`close_codes::SILENT_SLOT = 0x0D`, `EvictionCause::Silence`, permanent refusal) only if decrypted received frames increase on a later tick (proving a live client behind a stopped game). A completely quiet link is left to QUIC idle timeout, or closed cleanly without marking after `TRANSPORT_QUIET_GRACE = 15s` (still resumable).
- **Lobby-violation eviction:** A pre-game lobby policy violation marks `EvictionCause::LobbyViolation` on the home relay, closes with `close_codes::LOBBY_VIOLATION` (`0x0F`), notifies the coordinator once, and refuses readmission without deciding the drop hold.

### Region-label release

The coordinator includes the session's `relay_id → region` map in descriptors. Each relay withholds `RegionLabels` from local clients until `REGION_LABEL_RELEASE_DELAY = 10s` has elapsed on **that relay's own monotonic clock** since latching session start — preventing early-quit dodging without exposing a client-manipulable frame gate. (A re-home replacement latches start on adoption and re-conceals changed maps for 10s.)
