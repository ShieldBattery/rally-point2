//! Relay registry records and client/mesh endpoint shapes.
//!
//! [`RelayHello`] is a relay's enrollment message; [`RelayEntry`] is the
//! coordinator's registry record; [`RelayEndpoint`] and [`RelayPeer`] are the
//! client-facing and mesh-facing views built from it.

use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

use crate::ids::RelayId;
use crate::version::ProtocolVersion;

use super::RegionId;

// ---------------------------------------------------------------------------
// Relay registry (coordinator ⇄ relay)
// ---------------------------------------------------------------------------

/// Capability tag for home-side drop finalization (`FinalizeDrop` handshake,
/// unproven-count stripping, and `SessionDescriptor::finalized_drops`).
/// Placement never mixes capable and legacy relays in one session.
pub const CAPABILITY_FINALIZED_DROP_V1: &str = "finalized_drop_v1";

/// Capability tag for rollback sessions (state-hash comparison in place of
/// native sync; requires [`CAPABILITY_FINALIZED_DROP_V1`]).
pub const CAPABILITY_ROLLBACK_V1: &str = "rollback_v1";

/// Capability tag for admission connection-evidence config and reporting.
pub const CAPABILITY_EVIDENCE_V1: &str = "evidence_v1";

/// Capability tag for periodic connection-evidence collection on `rp2/3`.
pub const CAPABILITY_PERIODIC_EVIDENCE_V1: &str = "periodic_evidence_v1";

/// Capability tag for explicit descriptor installation barriers (`ack_id` /
/// `DescriptorsApplied`). Coordinators skip the barrier for relays without it.
pub const CAPABILITY_DESCRIPTOR_ACK_V1: &str = "descriptor_ack_v1";

/// Fleet-wide ceiling on player token lifetime (24 hours).
///
/// The coordinator clamps `player_token_lifetime` to this bound and relays size
/// retired-session tombstone retention past it so a stale token can never
/// outlive the tombstone refusing its re-dial.
pub const MAX_PLAYER_TOKEN_LIFETIME_SECS: u64 = 24 * 60 * 60;

/// First frame a relay sends on its control connection
/// ([`super::RelayToCoordinator::Hello`]) to enroll in the coordinator's registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RelayHello {
    /// Stable coordinator-assigned relay ID, unique within the fleet.
    pub relay_id: RelayId,
    /// Primary public address where clients and peer relays connect.
    pub relay_addr: SocketAddr,
    /// Newest protocol version implemented (top of the negotiation window).
    /// No overlap closes with [`crate::version::CONTROL_CLOSE_PROTOCOL_MISMATCH`].
    pub protocol: ProtocolVersion,
    /// DER-encoded self-signed TLS leaf certificate pinned by clients and peers.
    #[serde(with = "super::serde_bytes")]
    pub cert_der: Vec<u8>,
    /// Oldest protocol version still spoken (defaults to `protocol` when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_protocol: Option<ProtocolVersion>,
    /// Optional capability tags (e.g., [`CAPABILITY_FINALIZED_DROP_V1`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    /// Complete advertised address set in preference order (includes `relay_addr`
    /// when non-empty; empty means single-address relay).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relay_addrs: Vec<SocketAddr>,
    /// Configured region served by this relay (`None` = untagged fallback).
    /// Unknown regions fail enrollment with [`crate::version::CONTROL_CLOSE_UNKNOWN_REGION`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<RegionId>,
    /// One-time enrollment token minted by a ledger-backed coordinator at launch.
    /// Consumed on first enroll to bind `cert_der`; ignored on later reconnects.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enroll_token: Option<String>,
    /// Random per-process ID drawn once at startup so the coordinator can tell
    /// a control-connection redial (same process, memory intact) from a restart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_id: Option<u64>,
}

impl RelayHello {
    /// Creates a minimal hello (single version, single address). Use builders
    /// to attach `min_protocol`, `capabilities`, `relay_addrs`, `region`,
    /// `enroll_token`, and `boot_id`.
    pub fn new(
        relay_id: RelayId,
        relay_addr: SocketAddr,
        protocol: ProtocolVersion,
        cert_der: Vec<u8>,
    ) -> Self {
        Self {
            relay_id,
            relay_addr,
            protocol,
            cert_der,
            min_protocol: None,
            capabilities: Vec::new(),
            relay_addrs: Vec::new(),
            region: None,
            enroll_token: None,
            boot_id: None,
        }
    }

    /// Sets [`Self::capabilities`].
    pub fn with_capabilities(mut self, capabilities: Vec<String>) -> Self {
        self.capabilities = capabilities;
        self
    }

    /// Sets [`Self::min_protocol`] (widening negotiation to `[min, protocol]`).
    pub fn with_min_protocol(mut self, min: ProtocolVersion) -> Self {
        self.min_protocol = Some(min);
        self
    }

    /// Sets [`Self::relay_addrs`] (complete address set including `relay_addr`).
    pub fn with_relay_addrs(mut self, relay_addrs: Vec<SocketAddr>) -> Self {
        self.relay_addrs = relay_addrs;
        self
    }

    /// Sets [`Self::region`].
    pub fn with_region(mut self, region: RegionId) -> Self {
        self.region = Some(region);
        self
    }

    /// Sets [`Self::enroll_token`].
    pub fn with_enroll_token(mut self, token: String) -> Self {
        self.enroll_token = Some(token);
        self
    }

    /// Sets [`Self::boot_id`] (must stay constant for the process lifetime).
    pub fn with_boot_id(mut self, boot_id: u64) -> Self {
        self.boot_id = Some(boot_id);
        self
    }
}

/// Coordinator's registry record for an enrolled relay, used to build
/// [`RelayEndpoint`]s and [`RelayPeer`]s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayEntry {
    pub relay_id: RelayId,
    pub relay_addr: SocketAddr,
    pub protocol: ProtocolVersion,
    #[serde(with = "super::serde_bytes")]
    pub cert_der: Vec<u8>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relay_addrs: Vec<SocketAddr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    /// Enrolled region (`None` = untagged). Kept off [`RelayEndpoint`] and
    /// [`RelayPeer`] so clients cannot see regions before each relay's
    /// gameplay-elapsed `RegionLabels` release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<RegionId>,
}

impl From<&RelayEntry> for RelayPeer {
    fn from(e: &RelayEntry) -> Self {
        RelayPeer {
            relay_id: e.relay_id,
            relay_addr: e.relay_addr,
            cert_der: e.cert_der.clone(),
            relay_addrs: e.relay_addrs.clone(),
        }
    }
}

/// Client-facing relay endpoint returned in session and re-home responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayEndpoint {
    pub relay_id: RelayId,
    /// Primary/back-compat address.
    pub relay_addr: SocketAddr,
    /// Pinned TLS leaf certificate DER.
    #[serde(with = "super::serde_bytes")]
    pub cert_der: Vec<u8>,
    /// Complete advertised address set in relay preference order (empty = `relay_addr` only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relay_addrs: Vec<SocketAddr>,
}

impl RelayEndpoint {
    /// Candidate connect addresses in advertised preference order.
    pub fn addrs(&self) -> Vec<SocketAddr> {
        candidate_addrs(self.relay_addr, &self.relay_addrs)
    }

    /// First advertised address matching `is_ipv6`, or `None`.
    pub fn addr_for_family(&self, is_ipv6: bool) -> Option<SocketAddr> {
        addr_for_family(self.relay_addr, &self.relay_addrs, is_ipv6)
    }
}

impl From<&RelayEntry> for RelayEndpoint {
    fn from(e: &RelayEntry) -> Self {
        RelayEndpoint {
            relay_id: e.relay_id,
            relay_addr: e.relay_addr,
            cert_der: e.cert_der.clone(),
            relay_addrs: e.relay_addrs.clone(),
        }
    }
}

/// Mesh peer entry carried inside [`super::SessionDescriptor`]. Lower `relay_id`
/// dials higher; `cert_der` pins the peer's leaf cert on the dial side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayPeer {
    pub relay_id: RelayId,
    /// Primary/back-compat address.
    pub relay_addr: SocketAddr,
    /// Pinned TLS leaf certificate DER (empty falls back to configured mesh roots).
    #[serde(default, with = "super::serde_bytes")]
    pub cert_der: Vec<u8>,
    /// Complete advertised address set in preference order (empty = `relay_addr` only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relay_addrs: Vec<SocketAddr>,
}

impl RelayPeer {
    /// Candidate dial addresses in advertised preference order.
    pub fn addrs(&self) -> Vec<SocketAddr> {
        candidate_addrs(self.relay_addr, &self.relay_addrs)
    }

    /// First advertised address matching `is_ipv6`, or `None`.
    pub fn addr_for_family(&self, is_ipv6: bool) -> Option<SocketAddr> {
        addr_for_family(self.relay_addr, &self.relay_addrs, is_ipv6)
    }
}

fn candidate_addrs(relay_addr: SocketAddr, relay_addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    if relay_addrs.is_empty() {
        vec![relay_addr]
    } else {
        relay_addrs.to_vec()
    }
}

fn addr_for_family(
    relay_addr: SocketAddr,
    relay_addrs: &[SocketAddr],
    is_ipv6: bool,
) -> Option<SocketAddr> {
    candidate_addrs(relay_addr, relay_addrs)
        .into_iter()
        .find(|addr| addr.is_ipv6() == is_ipv6)
}
