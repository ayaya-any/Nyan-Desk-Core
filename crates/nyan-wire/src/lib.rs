//! Shared NyanWire v2 binary protocol, signaling protocol, relay handshake, and LAN discovery types.
//!
//! Shared across Windows Desktop (`Nyan-Desk`), Relay/Signaling Server (`Nyan-Desk-Service`),
//! and Android Client (`Nyan-Desk-android` via `nyan-android-ffi`).

pub mod lan;
pub mod protocol;
pub mod signal;
pub mod wire_codec;

pub use lan::*;
pub use protocol::*;
pub use signal::*;
pub use wire_codec::*;
