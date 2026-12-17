# mesh/

## Who owns what

- `mod.rs` — `MeshState` (the four mesh registries plus the
  `crate::session::SessionState` the same tasks carry) and the re-exports:
  everything outside reaches mesh items through `crate::mesh::X`. A function
  that needs no mesh registry takes `&SessionState` and is called with
  `&mesh.session`.
- `seen.rs` forward-once gate · `links.rs` link registry, provenance lease, RTT
  cache · `conditions.rs` outgoing sidecar samples · `frames.rs` frame builders ·
  `clock_heartbeat.rs` every relay's periodic copy of each rollback session clock ·
  `fan_out.rs` what leaves this relay · `forward.rs` turn delivery both ways ·
  `dispatch.rs` + `dispatch_finalize.rs` what arrives on the peer control stream
  · `join.rs` the Join-time reconcile re-sends.
- `link_run.rs` — `run_mesh_link`'s setup and `select!` skeleton; `link_arms.rs`
  / `link_commands.rs` hold the arm bodies as methods on `LinkDriver` (only that
  loop's locals bundled up), returning `ControlFlow::Break(exit)` where the loop
  used to `break exit`.
- `control/` Join source (coordinator descriptors → Join/Leave) · `edge/` the
  relay↔relay QUIC connection half · `dialer.rs` which peers to dial.

## Easy to break

- One QUIC connection per relay pair, lower id dials. Both directions admit via
  `claim_verified_mesh_link`: verify the datagram floor **before** claiming, or a
  refused connection kills the healthy link on its way out.
- A lease that loses provenance stops mutating shared state mid-frame: ingress
  runs inside `with_current`, awaits inside `await_while_current`.
- Dedup is per session, not per link, and sits above validation — only fanned-out
  turns advance it. `forwarded_count` refuses a sparse-cap-collapsed prefix.
- A mesh arrival never leaves this relay again, with one exception: when a slot
  makes this relay its home (`forward_adopted_turns`, at the slot link's resume
  anchor), its turns from the anchor that this relay holds only as mesh
  arrivals are forwarded once and re-tagged local in the ring. The client
  re-sends that range, but the forward gate already holds it and drops the
  copies, so nothing else would carry them to peers its old home missed.
- A Join anchors receive windows from the forward-gate cursors and asks the peer
  to replay from them. The ask is always `resuming` (a slot absent from the
  cursors asks for everything retained): no forward-gate history is not proof
  of no gap — a link can die after the start before any turn reached this
  relay. A peer drops an ask for a session it has not joined, and the accept
  side of a redial usually reads the dialer's ask before its own Join lands, so
  every Join asks again on the peer's first presence report.
  Anything replayed on a peer's Join-time arrival must also be re-sent there.
  The lobby log is one of these re-sends (`reconcile_lobby_on_join`): a lobby
  command crosses the mesh once, so the re-share is its only recovery from a
  dead link.
- Every inline reliable-stream write is deadline-bounded; a peer that stops
  reading would otherwise suspend the loop for every session on the pair. The
  unacked-window cap and a full forward queue both reset the link on purpose:
  the redial's reconcile plus resume replay is the recovery.
- The idle timer arms only after a link has served a session; a never-joined link
  must stay parked or the pair never comes back. A cross-tenant session-id
  collision is refused at Join; `Leave` matches the whole `SessionKey`.

## `control/` and `edge/`

- `control/`'s `desired` (coordinator intent) and `joined` (delivered state) maps
  are deliberately separate; every send is re-derived from their diff, so a lost
  command self-heals on the next reconcile instead of needing a retry path.
- `MeshControl::new` takes the relay's own `MeshState` and roster, always. There
  is no partially-wired variant: a descriptor must create the maker the turn
  path reads, retire the gate every ingress runs through, and drain the pen the
  turn funnel deposits into, and a control plane holding a private copy of any
  of those would drive state nothing reads.
- `control/apply.rs` is one long method on purpose: authority verdict, maker sync,
  region labels, provisional-turn drain, roster reconcile — reordering changes
  correctness (`gates.reopen` before `sync_maker`; drain after leave-seeding so a
  seeded-departed slot's journaled turns die at the fence).
- `edge/` only establishes the QUIC connection and hands `(peer_id, sender)` to the
  Join source; it never sends `Join`/`Leave` itself. The accept-side handshake
  permit is a process-wide `static Semaphore` held only across the handshake, so
  tests that exercise it must live in a single test function.
- `verify_mesh_peer_identity` is a no-op until the coordinator pushes a fleet map
  unless `require_peer_auth` is set, which fails closed from boot.

## Tests

`cargo test -p rally-point-relay --lib mesh::tests::`. Fixtures in `tests/mod.rs`
(`control_key`, `register_link_channels`, `test_mesh_state`, `test_maker`,
`joined_state`, `finalize_fixture` and its `FinalizeDrop`/result frame
builders); `test_mesh_state()` is production wiring with
a zero drop-unlock floor, so reach registries through it (`mesh.links`,
`mesh.session.side_channels.chat`) and override a field with `MeshState { links,
..test_mesh_state() }` rather than building registries up front. Real connections
come from `rally_point_transport::test_util::loopback(Edge::Mesh)`. Shrink a
production timing window with `SessionState::with_tunables(Tunables { .. ,
..Default::default() })`, don't sleep; wait on a real observable (a `Notify`, a
permit count) when you must.
