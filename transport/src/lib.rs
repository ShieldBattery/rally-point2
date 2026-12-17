//! `rally-point-transport` — per-link delivery over unreliable QUIC datagrams.
//!
//! Shared by [`client`](../rally_point_client) and [`relay`](../rally_point_relay),
//! with one instance per link (`client ↔ home relay` and `relay ↔ relay`).
//!
//! **Deliberately not a reliable-ordered protocol:**
//! - **App-level redundancy and acks:** QUIC supplies encryption, congestion
//!   control, MTU sizing, and migration, but its datagram API gives no
//!   per-datagram receipt. [`ack_manager`] packs unacked payloads redundantly
//!   into subsequent packets and retires them via selective acks — never
//!   retransmit-on-timeout.
//! - **Packet `seq` is an ack handle, not an ordering key:** Packets may arrive
//!   in any order. Each [`recv`](link::Link::recv) returns one packet's new
//!   deduplicated payloads, and the layer above (the client) restores per-slot
//!   game order so lockstep never pays head-of-line blocking or retransmit RTTs.
//! - **Origin identity:** Payloads carry their sender-assigned `seq` for dedup
//!   and retirement; `game_frame_count` is purely a consensus coordinate.
//! - **Shared QUIC/TLS config:** [`quic`] keeps client and relay aligned on
//!   protocol versions, ALPNs, and the `ring` crypto provider.

pub mod ack_manager;
pub mod link;
pub mod mesh_link;
pub mod quic;
pub(crate) mod sequence_buffer;

pub use ack_manager::{AckError, AckManager, GUARANTEED_DATAGRAM_BUDGET};
pub use link::{Link, LinkError, RECEIVE_WINDOW, Received};
pub use mesh_link::{MeshLink, MeshLinkError, MeshReceived, MeshSessionKey, should_dial_mesh};

pub mod beacon;
pub mod control;
pub(crate) mod control_framing;
pub mod mesh_control_stream;

#[cfg(test)]
mod recarry_sim;

#[cfg(any(test, feature = "test-util"))]
pub mod test_util;

/// Re-exports of the QUIC stack and its TLS layer, so a consumer pins exactly
/// the versions this crate was built against rather than declaring its own.
pub use {noq, rustls};
