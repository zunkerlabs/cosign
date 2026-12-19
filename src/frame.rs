//! Frames: the signed unit on the wire. Each Post Envelope carries one frame,
//! encrypted to its recipient ([`crate::encryption`]); a message that does not
//! fit in one is split over several, and every one of them is signed. SPEC.md
//! section 5.

use crate::composite::{OsRandomFailed, SIGNATURE_LEN};
use crate::identity::{Card, Fingerprint, Identity};
use crate::message::Kind;
use crate::session::{PolicyId, SessionId};
use crate::wire::{hash, Reader};

/// `ZCSG`.
const MAGIC: [u8; 4] = *b"ZCSG";
/// The protocol version.
pub const VERSION: u8 = 3;
/// The signature context of a frame.
const CONTEXT: &[u8] = b"zunker-cosign/v3/frame";

/// The length of the fixed fields.
const HEADER_LEN: usize = 4 + 1 + 1 + 1 + 4 * 32 + 8 + 8 + 2 + 2 + 4 + 32;
/// The largest Post payload, and so the largest encrypted frame: the
/// 262144-byte size class minus its 44-byte header.
pub const MAX_SEALED: usize = 262_144 - 44;
/// The largest signed frame: what fits in [`MAX_SEALED`] once encrypted.
const MAX_FRAME: usize = MAX_SEALED - crate::encryption::OVERHEAD;
/// Payload bytes in every frame of a message but the last.
pub const CHUNK_LEN: usize = MAX_FRAME - HEADER_LEN - SIGNATURE_LEN;
/// The largest message payload. A transaction over 100000 bytes is not
/// relayed, so every useful PCZT is far smaller; a Ready statement of 20
/// cosigners has about 81000 bytes.
pub const MAX_PAYLOAD: usize = 1024 * 1024;

/// The network of the threshold wallet. There is no value for Mainnet.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize, clap::ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    /// The public Testnet.
    Test,
    /// A local regtest chain.
    Regtest,
}

impl Network {
    /// The network byte on the wire, as ZIP 48 Revision 1 encodes it: 1 for
    /// Testnet and for regtest alike. Mainnet would be 0; this version has no
    /// Mainnet.
    pub fn to_byte(self) -> u8 {
        match self {
            Network::Test | Network::Regtest => TESTNET_BYTE,
        }
    }
}

/// The only network byte of this version: Testnet and regtest (ZIP 48).
pub const TESTNET_BYTE: u8 = 1;

/// The signed fields in front of the payload bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    /// What the message is.
    pub kind: Kind,
    /// The wallet's network byte: [`TESTNET_BYTE`], the only one.
    pub network: u8,
    /// The setup this message belongs to.
    pub session: SessionId,
    /// The policy it is bound to; all zero while the sender has none.
    pub policy: PolicyId,
    /// Who signed it.
    pub sender: Fingerprint,
    /// The only cosigner that may accept it.
    pub recipient: Fingerprint,
    /// Counts the sender's messages to this recipient in this session, from 1.
    pub seq: u64,
    /// The sender's clock, in seconds since the Unix epoch. For display only.
    pub created: u64,
    /// Which chunk this is.
    pub index: u16,
    /// How many there are.
    pub count: u16,
    /// The length of the whole payload.
    pub total: u32,
    /// BLAKE2b-256 of the whole payload.
    pub payload_hash: [u8; 32],
}

/// A frame whose signature has not been checked.
#[derive(Debug)]
pub struct Frame<'a> {
    /// The fields.
    pub header: Header,
    /// This frame's part of the payload.
    pub chunk: &'a [u8],
    signed: &'a [u8],
    signature: &'a [u8],
}

impl<'a> Frame<'a> {
    /// Parses a frame. There is exactly one encoding of each frame: anything
    /// else is `None`.
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        if bytes.len() > MAX_FRAME {
            return None;
        }
        let (signed, signature) =
            bytes.split_at_checked(bytes.len().checked_sub(SIGNATURE_LEN)?)?;
        let mut r = Reader::new(signed);
        if r.array()? != MAGIC || r.u8()? != VERSION {
            return None;
        }
        let header = Header {
            kind: Kind::from_byte(r.u8()?)?,
            network: Some(r.u8()?).filter(|b| *b == TESTNET_BYTE)?,
            session: SessionId(r.array()?),
            policy: PolicyId(r.array()?),
            sender: Fingerprint(r.array()?),
            recipient: Fingerprint(r.array()?),
            seq: r.u64()?,
            created: r.u64()?,
            index: r.u16()?,
            count: r.u16()?,
            total: r.u32()?,
            payload_hash: r.array()?,
        };
        let chunk = r.rest();
        let total = usize::try_from(header.total).ok()?;
        let (index, count) = (usize::from(header.index), usize::from(header.count));
        let valid = (1..=MAX_PAYLOAD).contains(&total)
            && header.seq > 0
            && count == total.div_ceil(CHUNK_LEN)
            && index < count
            && chunk.len() == CHUNK_LEN.min(total - index * CHUNK_LEN);
        valid.then_some(Frame {
            header,
            chunk,
            signed,
            signature,
        })
    }

    /// Whether `sender` signed this frame. The caller looks `sender` up by
    /// `header.sender`.
    pub fn verify(&self, sender: &Card) -> bool {
        sender.fingerprint() == self.header.sender
            && sender.key().verify(CONTEXT, self.signed, self.signature)
    }
}

/// The hash of a payload that its frames carry.
pub fn payload_hash(payload: &[u8]) -> [u8; 32] {
    hash(b"ZCosignPayload_1", &[payload])
}

/// Everything about an outgoing message except its sender and payload.
#[derive(Clone, Copy, Debug)]
pub struct Envelope {
    /// What the message is.
    pub kind: Kind,
    /// The wallet's network.
    pub network: Network,
    /// The setup.
    pub session: SessionId,
    /// The policy, or all zero.
    pub policy: PolicyId,
    /// The recipient.
    pub recipient: Fingerprint,
    /// The sequence number.
    pub seq: u64,
    /// The sender's clock.
    pub created: u64,
}

/// Why a message could not be signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SealError {
    /// The payload is empty or larger than [`MAX_PAYLOAD`].
    #[error("a message has {0} bytes; it must have 1 to {MAX_PAYLOAD}")]
    Size(usize),
    /// Randomness failed.
    #[error(transparent)]
    Random(#[from] OsRandomFailed),
}

/// Splits `payload` into signed frames.
pub fn seal(from: &Identity, to: &Envelope, payload: &[u8]) -> Result<Vec<Vec<u8>>, SealError> {
    let size = SealError::Size(payload.len());
    if payload.is_empty() || payload.len() > MAX_PAYLOAD {
        return Err(size);
    }
    let total = u32::try_from(payload.len()).map_err(|_| size)?;
    let count = u16::try_from(payload.len().div_ceil(CHUNK_LEN)).map_err(|_| size)?;
    let digest = payload_hash(payload);
    let sender = from.card().fingerprint();
    (0..count)
        .zip(payload.chunks(CHUNK_LEN))
        .map(|(index, chunk)| {
            let mut out = Vec::with_capacity(HEADER_LEN + chunk.len() + SIGNATURE_LEN);
            out.extend_from_slice(&MAGIC);
            out.extend_from_slice(&[VERSION, to.kind.to_byte(), to.network.to_byte()]);
            out.extend_from_slice(&to.session.0);
            out.extend_from_slice(&to.policy.0);
            out.extend_from_slice(&sender.0);
            out.extend_from_slice(&to.recipient.0);
            out.extend_from_slice(&to.seq.to_le_bytes());
            out.extend_from_slice(&to.created.to_le_bytes());
            out.extend_from_slice(&index.to_le_bytes());
            out.extend_from_slice(&count.to_le_bytes());
            out.extend_from_slice(&total.to_le_bytes());
            out.extend_from_slice(&digest);
            out.extend_from_slice(chunk);
            let signature = from.signing().sign(CONTEXT, &out)?;
            out.extend_from_slice(&signature);
            Ok(out)
        })
        .collect()
}
