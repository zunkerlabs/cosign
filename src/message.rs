//! What the frames carry. SPEC.md section 6.

use crate::composite::{OsRandomFailed, SIGNATURE_LEN};
use crate::identity::{Card, Fingerprint, Identity};
use crate::session::{PolicyId, SessionId};
use crate::wire::{hash, id32, Reader};

/// The signature context of a policy acknowledgement.
const ACK_CONTEXT: &[u8] = b"zunker-cosign/v3/policy-ack";
/// The signature context of a Ready statement.
const READY_CONTEXT: &[u8] = b"zunker-cosign/v3/ready";
/// The most pieces of evidence in one [`Refuse`].
pub const MAX_EVIDENCE: usize = 8;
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
    /// That the sender submitted a transaction.
    Status,
    /// That the sender holds all n acknowledgements, and which.
    Ready,
    /// That the sender refuses the setup or caught a cosigner equivocating,
    /// with the signed messages that show it.
    Refuse,
}

impl Kind {
    const ALL: [Kind; 8] = [
        Kind::KeyBatch,
        Kind::PolicyProposal,
        Kind::PolicyAck,
        Kind::PcztProposal,
        Kind::SignedCopy,
        Kind::Status,
        Kind::Ready,
        Kind::Refuse,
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

    /// Whether `other` states the same policy and batches. The signatures may
    /// differ: ML-DSA signatures are randomized.
    pub fn same_statement(&self, other: &PolicyAck) -> bool {
        (self.policy, &self.batches) == (other.policy, &other.batches)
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
    /// The sender submitted the transaction of `proposal`; `txid` is its ID.
    Broadcast,
}

/// Information for the other cosigners: a claim of its sender. No rule depends on it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Status {
    /// What happened.
    pub code: StatusCode,
    /// The proposal.
    pub proposal: ProposalId,
    /// The transaction ID in display order.
    #[serde(with = "crate::wire::hex_bytes")]
    pub txid: Vec<u8>,
    /// A short explanation: printable ASCII. Cosign sends none.
    pub text: String,
}

impl Status {
    /// That this cosigner submitted `txid`, the transaction of `proposal`.
    pub fn broadcast(proposal: ProposalId, txid: Vec<u8>) -> Self {
        Status {
            code: StatusCode::Broadcast,
            proposal,
            txid,
            text: String::new(),
        }
    }

    /// `code || proposal || txid || text`.
    pub fn encode(&self) -> Vec<u8> {
        let code = match self.code {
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

/// A cosigner's statement that it holds the acknowledgements of all n
/// cosigners, for one policy. It carries them, in roster order, so that a
/// receiver can find which cosigner signed something else to it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Ready {
    /// The policy hash.
    pub policy: PolicyId,
    /// One acknowledgement per cosigner, in roster order.
    pub acks: Vec<PolicyAck>,
    #[serde(with = "crate::wire::hex_bytes")]
    signature: Vec<u8>,
}

impl Ready {
    /// The transcript hash: the session, the policy, and each cosigner's
    /// fingerprint with what its acknowledgement states, in roster order.
    /// Acknowledgement signatures are left out, since they are randomized.
    pub fn transcript(
        session: SessionId,
        roster: &[Fingerprint],
        policy: PolicyId,
        acks: &[PolicyAck],
    ) -> [u8; 32] {
        let mut listed = Vec::new();
        for (who, ack) in roster.iter().zip(acks) {
            listed.extend_from_slice(&who.0);
            listed.extend_from_slice(&ack.policy.0);
            for b in &ack.batches {
                listed.extend_from_slice(&b.0);
            }
        }
        hash(b"ZCosignAckList_3", &[&session.0, &policy.0, &listed])
    }

    /// Signs a Ready statement over `acks`, which must all be for `policy`.
    pub fn sign(
        who: &Identity,
        session: SessionId,
        roster: &[Fingerprint],
        policy: PolicyId,
        acks: Vec<PolicyAck>,
    ) -> Result<Self, OsRandomFailed> {
        let transcript = Self::transcript(session, roster, policy, &acks);
        let signature = who.signing().sign(
            READY_CONTEXT,
            &[&session.0[..], &policy.0, &transcript].concat(),
        )?;
        Ok(Ready {
            policy,
            acks,
            signature,
        })
    }

    /// Whether `signer` signed this for `session`, and every acknowledgement in
    /// it is for this policy and valid under the card of its cosigner.
    pub fn verify(&self, signer: &Card, session: SessionId, roster: &[Card]) -> bool {
        if self.acks.len() != roster.len() {
            return false;
        }
        let acks_valid = roster
            .iter()
            .zip(&self.acks)
            .all(|(card, ack)| ack.policy == self.policy && ack.verify(card, session));
        let fingerprints: Vec<Fingerprint> = roster.iter().map(Card::fingerprint).collect();
        let transcript = Self::transcript(session, &fingerprints, self.policy, &self.acks);
        acks_valid
            && signer.key().verify(
                READY_CONTEXT,
                &[&session.0[..], &self.policy.0, &transcript].concat(),
                &self.signature,
            )
    }

    /// `policy || acknowledgements || signature`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.policy.0.to_vec();
        for ack in &self.acks {
            out.extend(ack.encode());
        }
        out.extend_from_slice(&self.signature);
        out
    }

    /// Reads a Ready statement for a wallet of `n` cosigners.
    pub fn decode(bytes: &[u8], n: usize) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let policy = PolicyId(r.array()?);
        let ack_len = 32 + 32 * n + SIGNATURE_LEN;
        let acks = (0..n)
            .map(|_| PolicyAck::decode(r.take(ack_len)?, n))
            .collect::<Option<_>>()?;
        let signature = r.take(SIGNATURE_LEN)?.to_vec();
        r.end()?;
        Some(Ready {
            policy,
            acks,
            signature,
        })
    }
}

/// Why a cosigner refuses, or what it caught. Only these fixed reasons go to
/// the other cosigners: no text of this machine does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RefuseReason {
    /// `accused` signed two messages that contradict each other.
    Equivocation,
    /// The coordinator's policy is not the policy of the key batches.
    PolicyMismatch,
    /// `accused` acknowledged another policy or other key batches. Who
    /// cheated is not known yet: it, or the owner of a batch.
    AckMismatch,
    /// `accused` sent a key batch with another name, type or network.
    InvalidBatch,
    /// devtool cannot make a policy of the key batches.
    BatchesUnusable,
    /// The sender's own keys are not in the policy.
    OwnKeysMissing,
    /// devtool reads another policy ID or threshold than agreed.
    DevtoolDisagrees,
}

impl RefuseReason {
    const ALL: [RefuseReason; 7] = [
        RefuseReason::Equivocation,
        RefuseReason::PolicyMismatch,
        RefuseReason::AckMismatch,
        RefuseReason::InvalidBatch,
        RefuseReason::BatchesUnusable,
        RefuseReason::OwnKeysMissing,
        RefuseReason::DevtoolDisagrees,
    ];

    fn to_byte(self) -> u8 {
        self as u8 + 1
    }

    fn from_byte(b: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.to_byte() == b)
    }

    /// Whether the reason names a cosigner.
    pub fn accuses(self) -> bool {
        matches!(
            self,
            RefuseReason::Equivocation | RefuseReason::AckMismatch | RefuseReason::InvalidBatch
        )
    }

    /// The reason in words, with the accused cosigner's name.
    pub fn describe(self, accused: &str) -> String {
        match self {
            RefuseReason::Equivocation => {
                format!("{accused} equivocated: it signed two messages that contradict each other")
            }
            RefuseReason::PolicyMismatch => {
                "the coordinator's policy is not the policy of the key batches that the cosigners sent and the agreed threshold".into()
            }
            RefuseReason::AckMismatch => format!(
                "{accused} acknowledged a different policy or different key batches; either {accused} or the owner of a batch equivocated"
            ),
            RefuseReason::InvalidBatch => {
                format!("{accused} sent a key batch with another name, type or network than its card")
            }
            RefuseReason::BatchesUnusable => "the key batches do not make a policy".into(),
            RefuseReason::OwnKeysMissing => "this cosigner's own keys are not in the policy".into(),
            RefuseReason::DevtoolDisagrees => {
                "devtool reads another policy ID or threshold than agreed".into()
            }
        }
    }
}

/// A message signed by a cosigner, attached to a [`Refuse`] as evidence.
/// Each can be checked by anyone with the cards of the session.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Evidence {
    /// An acknowledgement, with who signed it.
    Ack(Fingerprint, PolicyAck),
    /// A Ready statement, with who signed it.
    Ready(Fingerprint, Ready),
    /// A whole frame of a setup message (a key batch or a policy), as its
    /// sender signed it. It names its sender.
    Frame(#[serde(with = "crate::wire::hex_bytes")] Vec<u8>),
}

/// A refusal or an accusation, with its evidence.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Refuse {
    /// Why.
    pub reason: RefuseReason,
    /// The cosigner it names, if the reason names one.
    pub accused: Option<Fingerprint>,
    /// Signed messages that show it.
    pub evidence: Vec<Evidence>,
}

impl Refuse {
    /// Whether this refusal would not fit in one message.
    pub fn too_large(
        reason: RefuseReason,
        accused: Option<Fingerprint>,
        evidence: &[Evidence],
    ) -> bool {
        let refuse = Refuse {
            reason,
            accused,
            evidence: evidence.to_vec(),
        };
        refuse.encode().len() > crate::frame::MAX_PAYLOAD
    }

    /// `reason || accused || count || (type || length || body) * count`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![self.reason.to_byte()];
        out.extend_from_slice(&self.accused.map_or([0; 32], |f| f.0));
        out.push(u8::try_from(self.evidence.len()).expect("at most MAX_EVIDENCE"));
        for item in &self.evidence {
            let (kind, body) = match item {
                Evidence::Ack(who, ack) => (1, [&who.0[..], &ack.encode()].concat()),
                Evidence::Ready(who, ready) => (2, [&who.0[..], &ready.encode()].concat()),
                Evidence::Frame(frame) => (3, frame.clone()),
            };
            out.push(kind);
            out.extend_from_slice(&u32::try_from(body.len()).expect("small").to_le_bytes());
            out.extend(body);
        }
        out
    }

    /// Reads a refusal for a wallet of `n` cosigners. Signatures are not
    /// checked here.
    pub fn decode(bytes: &[u8], n: usize) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let reason = RefuseReason::from_byte(r.u8()?)?;
        let accused: [u8; 32] = r.array()?;
        let accused = (accused != [0; 32]).then_some(Fingerprint(accused));
        if accused.is_some() != reason.accuses() {
            return None;
        }
        let count = usize::from(r.u8()?);
        if count > MAX_EVIDENCE {
            return None;
        }
        let mut evidence = Vec::with_capacity(count);
        for _ in 0..count {
            let kind = r.u8()?;
            let len = usize::try_from(r.u32()?).ok()?;
            let mut body = Reader::new(r.take(len)?);
            evidence.push(match kind {
                1 => Evidence::Ack(
                    Fingerprint(body.array()?),
                    PolicyAck::decode(body.rest(), n)?,
                ),
                2 => Evidence::Ready(Fingerprint(body.array()?), Ready::decode(body.rest(), n)?),
                3 => Evidence::Frame(body.rest().to_vec()),
                _ => return None,
            });
        }
        r.end()?;
        Some(Refuse {
            reason,
            accused,
            evidence,
        })
    }
}
