//! What the frames carry. SPEC.md section 6.

use crate::composite::{OsRandomFailed, SIGNATURE_LEN};
use crate::identity::{Card, Identity};
use crate::session::{PolicyId, SessionId};
use crate::wire::{hash, id32, Reader};

/// The signature context of a policy acknowledgement.
const ACK_CONTEXT: &[u8] = b"zunker-cosign/v1/policy-ack";
/// The longest text of a [`Status`].
pub const MAX_TEXT: usize = 200;

/// The type of a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Kind {
    /// A cosigner's key batch, to every other cosigner.
    KeyBatch,
    /// The coordinator's policy, to every other cosigner.
    PolicyProposal,
    /// A cosigner's signature over the policy hash, to every other cosigner.
    PolicyAck,
    /// An unsigned PCZT, to every other cosigner.
    PcztProposal,
    /// A PCZT with the sender's signatures, to every other cosigner.
    SignedCopy,
    /// What the sender did.
    Status,
}

impl Kind {
    const ALL: [Kind; 6] = [
        Kind::KeyBatch,
        Kind::PolicyProposal,
        Kind::PolicyAck,
        Kind::PcztProposal,
        Kind::SignedCopy,
        Kind::Status,
    ];

    /// The byte on the wire, from 1.
    pub fn to_byte(self) -> u8 {
        self as u8 + 1
    }

    pub(crate) fn from_byte(b: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.to_byte() == b)
    }
}

id32! {
    /// The hash of a cosigner's key batch, byte for byte as it was sent.
    BatchDigest
}

id32! {
    /// The hash of a proposed PCZT.
    ProposalId
}

impl BatchDigest {
    /// The digest of `batch`.
    pub fn of(batch: &[u8]) -> Self {
        BatchDigest(hash(b"ZCosignKeyBatch1", &[batch]))
    }
}

impl ProposalId {
    /// The ID of the PCZT `pczt`.
    pub fn of(pczt: &[u8]) -> Self {
        ProposalId(hash(b"ZCosignProposal1", &[pczt]))
    }
}

/// A cosigner's statement that it verified a policy: the policy hash, and the
/// digest of the key batch that it received from (or, for its own, sent to)
/// each cosigner, in roster order. The signature does not depend on the
/// recipient, so anyone with the cards can check it later.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PolicyAck {
    /// The hash of the policy.
    pub policy: PolicyId,
    /// One digest per cosigner, in roster order.
    pub batches: Vec<BatchDigest>,
    #[serde(with = "crate::wire::hex_bytes")]
    signature: Vec<u8>,
}

impl PolicyAck {
    /// Signs an acknowledgement.
    pub fn sign(
        who: &Identity,
        session: SessionId,
        policy: PolicyId,
        batches: Vec<BatchDigest>,
    ) -> Result<Self, OsRandomFailed> {
        let signature = who
            .signing()
            .sign(ACK_CONTEXT, &Self::statement(session, policy, &batches))?;
        Ok(PolicyAck {
            policy,
            batches,
            signature,
        })
    }

    /// Whether `signer` signed this for `session`.
    pub fn verify(&self, signer: &Card, session: SessionId) -> bool {
        signer.key().verify(
            ACK_CONTEXT,
            &Self::statement(session, self.policy, &self.batches),
            &self.signature,
        )
    }

    fn statement(session: SessionId, policy: PolicyId, batches: &[BatchDigest]) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + 32 * batches.len());
        out.extend_from_slice(&session.0);
        out.extend_from_slice(&policy.0);
        for b in batches {
            out.extend_from_slice(&b.0);
        }
        out
    }

    /// `policy || batch digests || signature`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.policy.0);
        for b in &self.batches {
            out.extend_from_slice(&b.0);
        }
        out.extend_from_slice(&self.signature);
        out
    }

    /// Reads an acknowledgement for a wallet of `n` cosigners.
    pub fn decode(bytes: &[u8], n: usize) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let policy = PolicyId(r.array()?);
        let batches = (0..n)
            .map(|_| r.array().map(BatchDigest))
            .collect::<Option<_>>()?;
        let signature = r.take(SIGNATURE_LEN)?.to_vec();
        r.end()?;
        Some(PolicyAck {
            policy,
            batches,
            signature,
        })
    }
}

/// What a [`Status`] reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StatusCode {
    /// The sender holds every acknowledgement and recorded the policy.
    Ready,
    /// The sender refuses this setup for good.
    Refused,
    /// The sender submitted the transaction of `proposal`; `txid` is its ID.
    Broadcast,
}

/// Information for the other cosigners. Nothing depends on it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Status {
    /// What happened.
    pub code: StatusCode,
    /// The proposal, for `Broadcast`; otherwise zero.
    pub proposal: ProposalId,
    /// The transaction ID in display order, for `Broadcast`; otherwise zero.
    #[serde(with = "crate::wire::hex_bytes")]
    pub txid: Vec<u8>,
    /// A short explanation: printable ASCII.
    pub text: String,
}

impl Status {
    /// A status with no proposal. `text` is cut and cleaned to fit.
    pub fn new(code: StatusCode, text: &str) -> Self {
        Status {
            code,
            proposal: ProposalId([0; 32]),
            txid: vec![0; 32],
            text: text
                .chars()
                .map(|c| if printable(c) { c } else { '?' })
                .take(MAX_TEXT)
                .collect(),
        }
    }

    /// `code || proposal || txid || text`.
    pub fn encode(&self) -> Vec<u8> {
        let code = match self.code {
            StatusCode::Ready => 1,
            StatusCode::Refused => 2,
            StatusCode::Broadcast => 3,
        };
        [
            &[code],
            &self.proposal.0[..],
            &self.txid,
            self.text.as_bytes(),
        ]
        .concat()
    }

    /// Reads a status.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let code = match r.u8()? {
            1 => StatusCode::Ready,
            2 => StatusCode::Refused,
            3 => StatusCode::Broadcast,
            _ => return None,
        };
        let proposal = ProposalId(r.array()?);
        let txid = r.take(32)?.to_vec();
        let text = std::str::from_utf8(r.rest()).ok()?.to_owned();
        (text.len() <= MAX_TEXT && text.chars().all(printable)).then_some(Status {
            code,
            proposal,
            txid,
            text,
        })
    }
}

/// Only printable ASCII, so that a peer's text cannot drive our terminal.
fn printable(c: char) -> bool {
    c == ' ' || c.is_ascii_graphic()
}

/// `proposal || signed PCZT`.
pub fn encode_signed_copy(proposal: ProposalId, pczt: &[u8]) -> Vec<u8> {
    [&proposal.0[..], pczt].concat()
}

/// Reads a signed copy.
pub fn decode_signed_copy(bytes: &[u8]) -> Option<(ProposalId, &[u8])> {
    let mut r = Reader::new(bytes);
    let proposal = ProposalId(r.array()?);
    let pczt = r.rest();
    (!pczt.is_empty()).then_some((proposal, pczt))
}
