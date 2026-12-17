# rally-point2

All-Rust netcode v2 platform for [ShieldBattery](https://shieldbattery.net): a
portable client, a shared per-link transport layer, a validating relay + mesh,
and a multi-tenant coordinator. Replaces the Node.js `rally-point` with a newer,
more scalable protocol + server structure.

See the [architecture overview](docs/architecture.md) (and detailed subsystem docs in [`docs/architecture/`](docs/architecture/)) for how the protocol and services work, and [the performance guide](docs/performance.md) for microbenchmarks and relay load testing.

## Workspace

| Crate | Role |
|---|---|
| `proto` | Shared wire framing, control-plane messages, tokens, protocol versioning, close codes, and the SC:R command table. |
| `transport` | Per-link delivery over unreliable QUIC datagrams (ack + redundancy + dedup), shared by `client` and `relay`. |
| `client` | Portable, `unsafe`-free client endpoint linked into the ShieldBattery game DLL (`i686-pc-windows-msvc`). |
| `relay` | Validating relay: command validation, one-hop mesh, consensus (latency buffer, phase alignment, rollback clock, desync detection/eviction, synced leaves, finalized drops), periodic evidence, flight recorder. |
| `coordinator` | Multi-tenant control plane: relay registry & ledger, descriptor delivery, session setup/re-home, tenant HTTP API, webhooks, lifecycle reaps, presence, provisioning. |
| `loadgen` | End-to-end load generator for real coordinator, relay, QUIC, mesh, and client testing. |
| `infra/` | AWS Fargate/ECS Terraform stacks (not a Cargo crate — see [`infra/README.md`](infra/README.md)). |

## Development

```sh
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all
```

`relay` and `coordinator` are runnable today:

```sh
cargo run -p rally-point-relay -- --help
cargo run -p rally-point-coordinator -- --help
```

## License

Dual-licensed under either of [MIT](LICENSE-MIT) or
[Apache-2.0](LICENSE-APACHE) at your option. Unless you explicitly state
otherwise, any contribution intentionally submitted for inclusion in the work by
you, as defined in the Apache-2.0 license, shall be dual-licensed as above,
without any additional terms or conditions.
