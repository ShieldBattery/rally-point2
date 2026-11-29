# Relay performance workflow

This repository has two complementary performance harnesses:

- Criterion microbenchmarks isolate transport and relay hot paths. They are fast
  enough to run while changing an implementation and report statistical
  before/after deltas.
- `rally-point-loadgen` drives real coordinator, relay, QUIC, validation, mesh,
  and client code. The relay's task-stats line pairs VM/container CPU with actual
  validated-turn and local-delivery rates, while the loadgen reports latency,
  stalls, delivery counts, and a self-describing JSON workload.

Neither harness changes the transport model. In particular, benchmark results
must never be used to justify ordered delivery, timeout retransmission, or
relay-side turn reordering; those would measure a different protocol.

The first staging capacity sweep and its interpretation are recorded in
[`staging-load-baseline-2026-07.md`](staging-load-baseline-2026-07.md). Treat it
as a planning baseline, not a substitute for repeating the matrix after a
material hot-path, runtime, or infrastructure change.

## Microbenchmarks

The suites live in `transport/benches/hot_paths.rs` and
`relay/benches/hot_paths.rs`.

Run them normally:

```sh
cargo bench -p rally-point-transport --bench hot_paths
cargo bench -p rally-point-relay --bench hot_paths
```

For an optimization, save the unchanged implementation as a named baseline,
then compare the candidate against it on the same machine:

```sh
# Unchanged implementation (usually main, with the same benchmark harness).
cargo bench -p rally-point-transport --bench hot_paths -- --save-baseline main
cargo bench -p rally-point-relay --bench hot_paths -- --save-baseline main

# Candidate implementation.
cargo bench -p rally-point-transport --bench hot_paths -- --baseline main
cargo bench -p rally-point-relay --bench hot_paths -- --baseline main
```

The benchmark source itself must be identical on both revisions. The easiest
workflow is to land the harness before the optimization; for an older revision,
use a temporary worktree and apply only the harness (plus the smallest API
adapter needed to express the same operation). Comparing two different benchmark
bodies is not a before/after measurement.

A positional Criterion filter shortens the loop while working on one area:

```sh
cargo bench -p rally-point-transport --bench hot_paths -- ack_manager/build_ack_history
cargo bench -p rally-point-relay --bench hot_paths -- validation/clean
```

Criterion stores local samples under `target/criterion`; they are machine-local
artifacts and are not committed. Use the same host, build profile, power mode,
and background-load conditions for both sides. Treat changes whose confidence
intervals overlap as inconclusive and repeat them before keeping extra
complexity.

On a hybrid CPU (performance + efficiency cores), the OS can move the
single-threaded benchmark between core types mid-run; on an i7-14700KF that
alone swung individual cases by ±50–100% between two runs of identical
binaries. Pin both sides to one performance core. Child processes inherit
affinity, so pin the shell before running `cargo bench`:

```sh
taskset -c 4 cargo bench ...                                    # Linux
(Get-Process -Id $PID).ProcessorAffinity = 0x10; cargo bench ...  # PowerShell, logical CPU 4
```

Even pinned, rerunning the unchanged baseline on that machine drifted ~5%
geomean and up to ~15% on individual allocation-heavy cases, so run the
baseline twice and treat that spread as the noise floor.

The current cases cover:

- redundancy packing when the unacked window fits and when the datagram budget
  is constrained;
- reliable-cursor retirement with unrelated slots present (also a regression
  guard: a repeated range-search/remove implementation measured no better than
  the single-pass retain and was not kept);
- receive ack-history construction;
- clean and sanitizing command validation;
- in-order mesh dedup, the warm per-session registry path, and turn-ring writes.
- consensus target calculation at realistic roster sizes and single-slot versus
  one-element-batch condition ingestion.

## End-to-end relay runs

Build optimized binaries and start relays with task stats enabled. On Fargate,
the reporter automatically reads the task-local ECS metadata endpoint; outside
ECS it is a no-op.

```sh
cargo build --release -p rally-point-relay -p rally-point-coordinator -p rally-point-loadgen

# Add this to each relay invocation/environment.
--task-stats-interval-secs 5
```

Run the load generator long enough to leave a steady-state window after the
arrival ramp. The tenant key and region names are deployment-specific:

```sh
target/release/rally-point-loadgen \
  --coordinator-url https://COORDINATOR \
  --tenant TENANT \
  --client-key ED25519_SEED_HEX \
  --sessions 200 \
  --arrival-rate 10 \
  --players 4 \
  --game-secs 180 \
  --turn-rate 24 \
  --turn-bytes 16 \
  --slot-regions us-west,us-east \
  --json-out run.json
```

The JSON includes the complete workload, wall time, actual sent/delivered rates,
exact expected/distinct/missing/duplicate delivery counts, complete/timed-out
session counts, latency distributions, stalls, and connection outcomes. Players
start from one session-wide rendezvous, emit exactly `game_secs * turn_rate`
frames each, and remain connected through a shared bounded delivery drain, so a
missing terminal suffix cannot be hidden by independently timed leaves. A relay
task-stats line
reports CPU and network rates plus actual validated-turn, distinct mesh-ingress,
and local-delivery rates. Local validation and delivery totals reuse the flight
recorder's existing per-slot atomics and are summed only at the task-stats poll.
Distinct mesh ingress is counted immediately after session-level dedup, while
the turn ring already holds its record lock. Measurement therefore adds neither
a second per-turn atomic update nor a new lock acquisition.

Use `cpu_cores_used` as the primary capacity numerator. It is the container's
CPU-time delta divided by the ECS stats provider's own sample-clock delta (`1.0`
is one fully occupied core), so a cached metadata response is omitted rather
than appearing as a false zero followed by a false catch-up spike. The log also
includes `cpu_total_usage_ns` and `provider_read_unix_ns`; use their first-to-last
deltas for the most robust whole-window result. Those cumulative CPU and work
totals are the canonical measurements.
`cpu_pct` is retained as Docker's conventional host-system-counter formula, but
that host-relative counter is noticeably noisier across Fargate placements.
For a 0.5-vCPU task, divide `cpu_cores_used` by `0.5` (or multiply by 200) to get
task-allotment utilization; for a 1-vCPU task, multiply by 100.

To tell why identical work costs different CPU on different task placements,
the reporter also logs host diagnostics. `cpu_user_cores_used` and
`cpu_kernel_cores_used` split `cpu_cores_used` into user-mode and kernel-mode
time over the same interval (a kernel-heavy split points at a costlier
network/kernel path). `cpu_steal_pct` is the share of CPU time the kernel
accounted as steal since the previous tick, from `/proc/stat`: time the guest
was runnable but the hypervisor ran something else. It shows that time was
lost, not why, and a zero is only meaningful once the deployed platform has
been seen to report steal at all. It is absent on the first tick. Once at
startup a `relay host facts` line records `cpu_implementer`, `cpu_part`,
`cpu_variant`, `cpu_revision`, `cpu_model` (decoded Neoverse name or x86 model
name), `logical_cpus`, `kernel_release`, and `calibration_ns`, the best of
five runs of a fixed CPU-bound workload. `calibration_ns` is wall-clock time,
so it is a startup elapsed-time signal rather than a pure per-core speed:
scheduling delay across all five runs raises it on identical hardware. Compare
it only between tasks on the same relay build, and read it alongside the CPU
identity, steal, and the user/kernel split rather than on its own; changing
the workload invalidates comparison with earlier logs. The `task limits
recorded` line also carries the task's `availability_zone`, logged once the
zone is known or after a few further metadata reads have failed to supply it.

The `estimated_cpu_ns_per_*` fields pair independently sampled CPU and relay-work
counters, so they are explicitly estimates. They are emitted only when the ECS
provider interval and local work interval are within 20%; check
`cpu_work_intervals_aligned` and use the cumulative totals directly when it is
false. The original `cpu_ns_per_*` keys remain as compatibility aliases with the
same values and should not be interpreted as exact. The three estimates use
these denominators:

- `estimated_cpu_ns_per_validated_turn` is useful for identical client-ingress
  and topology runs;
- `estimated_cpu_ns_per_ingress_turn` divides by locally validated plus distinct
  mesh-origin turns, making it the all-ingress denominator for split-relay
  topologies;
- `estimated_cpu_ns_per_local_delivery` captures fan-out work, but does not
  include mesh sends as a separate unit.

`mem_limit_mib` remains numeric for structured-log consumers. When task metadata
has not yet supplied a valid limit and the container reports the cgroup
unlimited sentinel, it is `0` and `mem_limit_known` is false. The reporter
retries task metadata until both CPU and memory allocations are valid, then
caches them for the task's lifetime.

`mesh_ingress_turns_per_sec` counts only the first mesh copy of each
`(slot, seq)` that wins session dedup. Redundant or replayed copies rejected by
that gate do not inflate it. `ingress_turns_per_sec` is the sum of that rate and
`validated_turns_per_sec`. The corresponding `validated_turns_total`,
`mesh_ingress_turns_total`, and `ingress_turns_total` fields expose the sampled
cumulative counters, making a relay restart or counter reset visible when
filtering steady-state plateaus.

Keep topology identical when comparing any value. A split two-relay game does
different work from a single-relay game even if both validate the same number of
client turns.

For the one-hop relay invariant, also compare aggregate relay `net_tx_mibps`.
With `R` relays serving one session, one locally originated turn should enter
exactly `R - 1` mesh links. Any build that re-forwards the first mesh copy at
each receiver instead performs `R * (R - 1)` mesh sends before session-level
dedup catches the echoes, so the waste grows linearly with relay count even when
client delivery totals look identical.

Use this minimum matrix to reveal where a change helps:

| Axis | Runs | What it separates |
| --- | --- | --- |
| Topology | one relay; two relays with alternating slot regions | client-edge cost from mesh cost |
| Players/session | 2, 4, 8 | fixed per-turn work from local fan-out slope |
| Turn size | 16, 256, 1024 bytes | fixed bookkeeping from encode/copy/bandwidth cost |
| Concurrency | increase sessions to roughly 50%, 70%, then 90% CPU | low-load latency from saturation behavior |

For each point, run at least three repetitions. Compute steady-state CPU from
the first-to-last cumulative CPU and provider-time deltas after the ramp and
before teardown, deduplicating repeated provider timestamps. Compare medians of
fresh interval samples as a secondary noise check; also require that p99 fan-out
latency, stalls, clean endings, and delivery counts do not regress. CPU is not a
win if the change merely drops or delays work.

## Profiling a remaining hotspot

Use the microbench result to decide whether a small function is worth inspecting.
Use the real load run to find cross-module costs that a microbenchmark cannot
represent. On a Linux relay host, sampling `perf` against an optimized binary is
the most direct CPU flame graph/input; hardware counters from `perf stat` help
separate fewer instructions from fewer cache misses. Allocation profilers such
as heaptrack are useful when the CPU profile points into allocator paths.

Profile the same steady workload used for the comparison, and record the exact
git revision, relay arguments, workload JSON, VM/task size, and topology beside
the profile. Without those, two profiles are not meaningfully comparable.
