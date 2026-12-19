//! Zunker Cosign: an authenticated, end-to-end encrypted channel between the
//! cosigners of a ZIP 48 Revision 1 post-quantum threshold wallet, carried
//! over Zunker Post mailboxes. The protocol is specified in `SPEC.md`.
//!
//! **Testnet and regtest only. The cryptography has not been reviewed.**
//!
//! - [`composite`]: hybrid Ed25519 + ML-DSA-65 signatures (RFC 10073).
//! - [`identity`]: a cosigner's long-term identity, its card and fingerprint.
//! - [`frame`]: the signed unit on the wire, one per Post Envelope.
//! - [`encryption`]: hybrid X25519 + ML-KEM-768 (X-Wing) encryption of each
//!   frame to its recipient.
//! - [`message`]: what the frames carry.
//! - [`session`]: one wallet's protocol state, and the rule that a policy is
//!   unusable before every cosigner has acknowledged it.
//! - [`multisig`]: the threshold wallet commands of `zcash-devtool`.
//! - [`channel`]: frames over Zunker Post.
//! - [`store`]: what is kept on disk.
//! - [`driver`]: the steps that the commands run.
//! - [`zip48`]: ZIP 48's policy hash of the policies that Cosign carries.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod channel;
pub mod composite;
pub mod driver;
pub mod encryption;
pub mod frame;
pub mod identity;
pub mod message;
pub mod multisig;
pub mod session;
pub mod store;
mod wire;
pub mod zip48;
