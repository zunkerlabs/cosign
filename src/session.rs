//! One threshold wallet's state on the channel: who the cosigners are, what
//! arrived from each, and whether the policy may be used. SPEC.md sections 4,
//! 7 and 8.
//!
//! Nothing here reads a clock, a file or the network, so every rule can be
//! tested directly.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::composite::OsRandomFailed;
use crate::frame::{payload_hash, seal, Envelope, Frame, Network, SealError};
use crate::identity::{valid_name, Card, Fingerprint, Identity};
use crate::message::{
    decode_signed_copy, encode_signed_copy, BatchDigest, Kind, PolicyAck, ProposalId, Status,
    StatusCode,
};
use crate::multisig::DevtoolConfig;
use crate::wire::{hash, hex_bytes, id32};

id32! {
    /// Identifies one setup: everything the cosigners agree on before the policy exists.
    SessionId
}

id32! {
    /// The hash of a policy. It equals the policy ID that devtool prints.
    PolicyId
}

impl PolicyId {
    /// What a message carries while its sender has no policy yet.
    pub const NONE: PolicyId = PolicyId([0; 32]);

    /// The ID of the policy with the binary encoding `policy`: devtool's
    /// `Policy::id`, BLAKE2b-256 with its personalization.
    pub fn of(policy: &[u8]) -> Self {
        PolicyId(hash(b"ZcashPQMultisigP", &[policy]))
    }
}

/// The fewest and the most cosigners (ZIP 48 Revision 1).
const COSIGNERS: std::ops::RangeInclusive<usize> = 2..=20;
/// The most keys devtool puts in a batch.
const MAX_KEYS: u32 = 100;
/// The largest key batch or policy that is stored, well above devtool's largest.
const MAX_SETUP_BYTES: usize = 128 * 1024;
/// Incomplete messages held per sender.
const MAX_PARTIAL: usize = 8;
/// Proposals, and signed copies, held per sender.
const MAX_SPENDS: usize = 256;
/// Rejections kept for `status`.
const MAX_REJECTIONS: usize = 100;

/// What every cosigner states, on its own, about the wallet. Two cosigners who
/// state different things are in different sessions and cannot hear each other.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Terms {
    /// The name of the threshold wallet.
    pub name: String,
    /// Its network.
    pub network: Network,
    /// Signatures needed for a spend.
    pub required: u8,
    /// Keys, and so addresses, per cosigner.
    pub keys: u32,
    /// Every cosigner, sorted by fingerprint. This is also the policy's order.
    pub roster: Vec<Card>,
    /// The one that sends the policy.
    pub coordinator: Fingerprint,
    /// The coordinator's random join code. It separates setups with equal terms.
    pub code: String,
}

/// Why [`Terms`] are unusable.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TermsError {
    /// The wallet name.
    #[error("a wallet name is 1 to 32 letters, digits, spaces, '.', '_' or '-', and starts with a letter or digit")]
    Name,
    /// The number of cosigners.
    #[error("the wallet has {0} cosigners; it must have 2 to 20")]
    Cosigners(usize),
    /// The threshold.
    #[error("{0} signatures of {1} cosigners is not a threshold")]
    Threshold(u8, usize),
    /// The number of keys.
    #[error("a wallet has 1 to 100 keys per cosigner")]
    Keys,
    /// Two cosigners have the same name or the same signing key.
    #[error("two cosigners have the same name, signing key or mailbox")]
    Repeated,
    /// The coordinator is not a cosigner.
    #[error("the coordinator is not one of the cosigners")]
    Coordinator,
    /// The join code is malformed.
    #[error("a join code is 32 hexadecimal characters")]
    Code,
}

impl Terms {
    /// Sorts the roster and checks everything.
    pub fn checked(mut self) -> Result<Self, TermsError> {
        self.roster.sort_by_key(Card::fingerprint);
        let n = self.roster.len();
        if !valid_name(&self.name) {
            return Err(TermsError::Name);
        }
        if !COSIGNERS.contains(&n) {
            return Err(TermsError::Cosigners(n));
        }
        if self.required == 0 || usize::from(self.required) > n {
            return Err(TermsError::Threshold(self.required, n));
        }
        if !(1..=MAX_KEYS).contains(&self.keys) {
            return Err(TermsError::Keys);
        }
        let distinct = |values: Vec<&[u8]>| values.iter().collect::<BTreeSet<_>>().len() == n;
        if !distinct(self.roster.iter().map(|c| c.name().as_bytes()).collect())
            || !distinct(self.roster.iter().map(|c| c.key().as_bytes()).collect())
            || !distinct(self.roster.iter().map(|c| c.mailbox().as_bytes()).collect())
        {
            return Err(TermsError::Repeated);
        }
        if self.card(&self.coordinator).is_none() {
            return Err(TermsError::Coordinator);
        }
        if hex::decode(&self.code).map(|c| c.len()) != Ok(16) {
            return Err(TermsError::Code);
        }
        Ok(self)
    }

    /// The session ID.
    pub fn id(&self) -> SessionId {
        let name = self.name.as_bytes();
        let len = |n: usize| u8::try_from(n).expect("checked: at most 32");
        let code = hex::decode(&self.code).expect("checked: hexadecimal");
        let fingerprints: Vec<u8> = self.roster.iter().flat_map(|c| c.fingerprint().0).collect();
        SessionId(hash(
            b"ZCosignSession_1",
            &[
                &[self.network.to_byte(), len(name.len())],
                name,
                &[self.required, len(self.roster.len())],
                &self.keys.to_le_bytes(),
                &fingerprints,
                &self.coordinator.0,
                &code,
            ],
        ))
    }

    /// The card of a cosigner.
    pub fn card(&self, who: &Fingerprint) -> Option<&Card> {
        self.roster.iter().find(|c| c.fingerprint() == *who)
    }

    fn name_of(&self, who: &Fingerprint) -> String {
        self.card(who)
            .map_or_else(|| who.short(), |c| c.name().to_owned())
    }
}

/// Why a frame was not accepted. None of these changes what is already stored.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Reject {
    /// Not a frame of this version, or not canonical.
    #[error("not a valid frame")]
    Malformed,
    /// For another network.
    #[error("the message is for another network")]
    OtherNetwork,
    /// For another setup.
    #[error("the message is for another wallet setup")]
    OtherSession,
    /// Addressed to another cosigner: someone forwarded it.
    #[error("the message is addressed to another cosigner")]
    NotForMe,
    /// The sender is not one of the cosigners.
    #[error("the sender {0} is not a cosigner of this wallet")]
    NotAMember(String),
    /// The signature is not by the claimed sender over these bytes.
    #[error("the signature of {0} is invalid: the message was forged or changed")]
    BadSignature(String),
    /// The same message again.
    #[error("replayed message {1} of {0}")]
    Replay(String, u64),
    /// Another message with a sequence number already used.
    #[error("{0} used sequence number {1} for two messages")]
    ReusedSeq(String, u64),
    /// Bound to a policy other than this wallet's.
    #[error("the message of {0} is bound to another policy")]
    OtherPolicy(String),
    /// The content does not decode, or does not match the signed header.
    #[error("the {1:?} message of {0} is malformed")]
    BadBody(String, Kind),
    /// Only the coordinator proposes a policy.
    #[error("{0} sent a policy but is not the coordinator")]
    NotCoordinator(String),
    /// The sender replaced something that cannot be replaced.
    #[error("{0} sent a second, different {1:?}")]
    Conflict(String, Kind),
    /// A limit on stored messages was reached.
    #[error("too many messages of {0} are stored")]
    TooMany(String),
    /// This wallet refused the setup; it takes no more messages.
    #[error("this setup was refused")]
    SetupRefused,
}

/// Why the policy cannot be used now.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NotUsable {
    /// Refused for good.
    #[error("this wallet refused the setup and will never use its policy: {0}")]
    Refused(String),
    /// No verified policy yet.
    #[error("there is no verified policy yet")]
    NoPolicy,
    /// Acknowledgements are missing.
    #[error("the policy is not acknowledged by: {}", .0.join(", "))]
    MissingAcks(Vec<String>),
    /// An acknowledgement that does not match: the state file was changed.
    #[error("the stored acknowledgement of {0} does not match the policy")]
    BadAck(String),
    /// devtool has not recorded the policy.
    #[error("the policy is acknowledged by all, but devtool has not recorded it yet")]
    NotRecorded,
}

/// Where the setup is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Phase {
    /// Key batches are missing.
    KeyBatches,
    /// Waiting for the coordinator's policy, or verifying it.
    Policy,
    /// Acknowledgements are missing.
    Acks,
    /// Every acknowledgement is here; devtool has to record the policy.
    Recording,
    /// The policy is usable.
    Active,
    /// Refused for good.
    Refused,
}

/// A byte string that is hex in JSON.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Blob(#[serde(with = "hex_bytes")] pub Vec<u8>);

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Partial {
    created: u64,
    kind: Kind,
    policy: PolicyId,
    total: u32,
    count: u16,
    hash: Blob,
    chunks: BTreeMap<u16, Blob>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Peer {
    /// Messages sent to this cosigner.
    sent: u64,
    /// Complete messages from it: sequence number to payload hash.
    seen: BTreeMap<u64, Blob>,
    partial: BTreeMap<u64, Partial>,
}

/// A frame to deposit.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Outgoing {
    /// Whose mailbox it goes to.
    pub to: Fingerprint,
    /// The signed frame.
    pub frame: Blob,
    /// Whether a Mailbox Server took it.
    pub delivered: bool,
}

/// A PCZT that a cosigner proposed.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Proposal {
    /// Its ID.
    pub id: ProposalId,
    /// Who proposed it.
    pub from: Fingerprint,
    /// The proposer's clock.
    pub created: u64,
    /// The PCZT.
    pub pczt: Blob,
    policy: PolicyId,
}

/// A proposal with one cosigner's signatures.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedCopy {
    /// The proposal.
    pub proposal: ProposalId,
    /// Who signed.
    pub from: Fingerprint,
    /// The PCZT with the signatures.
    pub pczt: Blob,
    policy: PolicyId,
}

/// The state of one wallet. It is saved as JSON.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Session {
    /// What this cosigner agreed to.
    pub terms: Terms,
    /// This cosigner.
    pub me: Fingerprint,
    /// How to run devtool for this wallet.
    pub devtool: DevtoolConfig,
    batches: BTreeMap<Fingerprint, Blob>,
    /// The digest of the batch this cosigner issued, stored apart from `batches`.
    own_batch: Option<BatchDigest>,
    proposed: Option<Blob>,
    policy: Option<Blob>,
    acks: BTreeMap<Fingerprint, PolicyAck>,
    recorded: bool,
    refused: Option<String>,
    peers: BTreeMap<Fingerprint, Peer>,
    /// Every frame sent, so that it can be sent again.
    pub outbox: Vec<Outgoing>,
    proposals: Vec<Proposal>,
    copies: Vec<SignedCopy>,
    statuses: BTreeMap<Fingerprint, Vec<Status>>,
    rejections: Vec<String>,
}

impl Session {
    /// A new session of `me` under `terms`.
    pub fn new(terms: Terms, me: Fingerprint, devtool: DevtoolConfig) -> Result<Self, TermsError> {
        let terms = terms.checked()?;
        if terms.card(&me).is_none() {
            return Err(TermsError::Coordinator);
        }
        let peers = terms
            .roster
            .iter()
            .map(Card::fingerprint)
            .filter(|f| *f != me)
            .map(|f| (f, Peer::default()))
            .collect();
        Ok(Session {
            terms,
            me,
            devtool,
            batches: BTreeMap::new(),
            own_batch: None,
            proposed: None,
            policy: None,
            acks: BTreeMap::new(),
            recorded: false,
            refused: None,
            peers,
            outbox: Vec::new(),
            proposals: Vec::new(),
            copies: Vec::new(),
            statuses: BTreeMap::new(),
            rejections: Vec::new(),
        })
    }

    /// Whether this cosigner is the coordinator.
    pub fn is_coordinator(&self) -> bool {
        self.terms.coordinator == self.me
    }

    /// The name of a cosigner.
    pub fn name_of(&self, who: &Fingerprint) -> String {
        self.terms.name_of(who)
    }

    /// The other cosigners.
    pub fn others(&self) -> Vec<Fingerprint> {
        self.peers.keys().copied().collect()
    }

    // ---- Receiving -------------------------------------------------------

    /// Takes one frame from the mailbox. `Ok(Some(_))` when it completed a
    /// message. A rejection is also recorded for `status`.
    pub fn ingest(&mut self, bytes: &[u8]) -> Result<Option<Kind>, Reject> {
        let result = self.accept_frame(bytes);
        if let Err(reject) = &result {
            self.note_rejection(reject.to_string());
        }
        result
    }

    /// Records a rejection for `status`.
    pub fn note_rejection(&mut self, what: String) {
        if self.rejections.len() == MAX_REJECTIONS {
            self.rejections.remove(0);
        }
        self.rejections.push(what);
    }

    fn accept_frame(&mut self, bytes: &[u8]) -> Result<Option<Kind>, Reject> {
        let frame = Frame::parse(bytes).ok_or(Reject::Malformed)?;
        let h = &frame.header;
        if h.network != self.terms.network {
            return Err(Reject::OtherNetwork);
        }
        if h.session != self.terms.id() {
            return Err(Reject::OtherSession);
        }
        // Who signed it comes before anything that depends on its content.
        let sender = h.sender;
        let card = self
            .terms
            .card(&sender)
            .filter(|_| sender != self.me)
            .ok_or_else(|| Reject::NotAMember(sender.short()))?;
        let name = card.name().to_owned();
        if !frame.verify(card) {
            return Err(Reject::BadSignature(name));
        }
        if h.recipient != self.me {
            return Err(Reject::NotForMe);
        }
        if self.refused.is_some() {
            return Err(Reject::SetupRefused);
        }

        let peer = self
            .peers
            .get_mut(&sender)
            .expect("every other member has an entry");
        if let Some(seen) = peer.seen.get(&h.seq) {
            return Err(if seen.0 == h.payload_hash {
                Reject::Replay(name, h.seq)
            } else {
                Reject::ReusedSeq(name, h.seq)
            });
        }
        if !peer.partial.contains_key(&h.seq) && peer.partial.len() >= MAX_PARTIAL {
            return Err(Reject::TooMany(name));
        }
        let fresh = Partial {
            created: h.created,
            kind: h.kind,
            policy: h.policy,
            total: h.total,
            count: h.count,
            hash: Blob(h.payload_hash.to_vec()),
            chunks: BTreeMap::new(),
        };
        let partial = peer.partial.entry(h.seq).or_insert_with(|| fresh.clone());
        let same = (partial.created, partial.kind, partial.policy, partial.total)
            == (fresh.created, fresh.kind, fresh.policy, fresh.total)
            && partial.hash == fresh.hash;
        if !same {
            return Err(Reject::ReusedSeq(name, h.seq));
        }
        if partial.chunks.contains_key(&h.index) {
            return Err(Reject::Replay(name, h.seq));
        }
        partial.chunks.insert(h.index, Blob(frame.chunk.to_vec()));
        if partial.chunks.len() < usize::from(partial.count) {
            return Ok(None);
        }

        let done = peer.partial.remove(&h.seq).expect("just filled");
        peer.seen.insert(h.seq, done.hash.clone());
        let payload: Vec<u8> = done.chunks.into_values().flat_map(|c| c.0).collect();
        if payload_hash(&payload)[..] != done.hash.0[..] {
            return Err(Reject::BadBody(name, done.kind));
        }
        self.accept_message(sender, name, done.kind, done.policy, done.created, payload)?;
        Ok(Some(done.kind))
    }

    fn accept_message(
        &mut self,
        from: Fingerprint,
        name: String,
        kind: Kind,
        policy: PolicyId,
        created: u64,
        payload: Vec<u8>,
    ) -> Result<(), Reject> {
        let bad = || Reject::BadBody(name.clone(), kind);
        // A key batch exists before the policy does; every later message names it.
        match kind {
            Kind::KeyBatch if policy != PolicyId::NONE => return Err(bad()),
            Kind::KeyBatch | Kind::Status => {}
            _ if policy == PolicyId::NONE => return Err(bad()),
            _ => {}
        }
        match kind {
            Kind::KeyBatch => {
                if payload.len() > MAX_SETUP_BYTES || !self.is_batch(&payload) {
                    return Err(bad());
                }
                match self.batches.get(&from) {
                    None => {
                        self.batches.insert(from, Blob(payload));
                    }
                    Some(_) => return Err(self.conflict(name, kind)),
                }
            }
            Kind::PolicyProposal => {
                if from != self.terms.coordinator {
                    return Err(Reject::NotCoordinator(name));
                }
                if payload.len() > MAX_SETUP_BYTES || PolicyId::of(&payload) != policy {
                    return Err(bad());
                }
                if self.proposed.is_some() {
                    return Err(self.conflict(name, kind));
                }
                self.proposed = Some(Blob(payload));
            }
            Kind::PolicyAck => {
                let ack = PolicyAck::decode(&payload, self.terms.roster.len()).ok_or_else(bad)?;
                let card = self.terms.card(&from).ok_or_else(bad)?;
                if ack.policy != policy || !ack.verify(card, self.terms.id()) {
                    return Err(bad());
                }
                if self
                    .acks
                    .get(&from)
                    .is_some_and(|old| (old.policy, &old.batches) != (ack.policy, &ack.batches))
                {
                    return Err(self.conflict(name, kind));
                }
                self.acks.insert(from, ack);
                self.compare_acks();
            }
            Kind::PcztProposal => {
                self.same_policy(policy, &name)?;
                if self.proposals.iter().filter(|p| p.from == from).count() >= MAX_SPENDS {
                    return Err(Reject::TooMany(name));
                }
                self.add_proposal(from, created, policy, payload);
            }
            Kind::SignedCopy => {
                self.same_policy(policy, &name)?;
                let (proposal, pczt) = decode_signed_copy(&payload).ok_or_else(bad)?;
                if self.copies.iter().filter(|c| c.from == from).count() >= MAX_SPENDS {
                    return Err(Reject::TooMany(name));
                }
                if self.copy_of(proposal, &from).is_some() {
                    return Err(Reject::Conflict(name, kind));
                }
                self.copies.push(SignedCopy {
                    proposal,
                    from,
                    pczt: Blob(pczt.to_vec()),
                    policy,
                });
            }
            Kind::Status => {
                let status = Status::decode(&payload).ok_or_else(bad)?;
                let list = self.statuses.entry(from).or_default();
                if list.len() >= MAX_SPENDS {
                    return Err(Reject::TooMany(name));
                }
                list.push(status);
            }
        }
        Ok(())
    }

    /// The parts of a key batch that this crate understands: devtool's magic,
    /// version, message type and the wallet's network.
    fn is_batch(&self, bytes: &[u8]) -> bool {
        bytes.len() > 7
            && bytes.starts_with(b"ZPQM\x01")
            && bytes[6] == self.terms.network.to_byte()
    }

    /// A message bound to another policy is refused. Before this cosigner has a
    /// policy it cannot tell, so the message waits and [`Session::adopt_policy`]
    /// drops it if it was for another one.
    fn same_policy(&self, policy: PolicyId, name: &str) -> Result<(), Reject> {
        match self.policy_id() {
            Some(own) if own != policy => Err(Reject::OtherPolicy(name.to_owned())),
            _ => Ok(()),
        }
    }

    /// During the setup, two versions of the same thing end it. Once the policy
    /// is recorded the second version is only rejected: every cosigner signed
    /// the first one, and no single cosigner may block the others' funds.
    fn conflict(&mut self, name: String, kind: Kind) -> Reject {
        let reject = Reject::Conflict(name, kind);
        if !self.recorded {
            self.refuse(reject.to_string());
        }
        reject
    }

    // ---- The policy ------------------------------------------------------

    /// Refuses this setup for good. The first reason stays.
    pub fn refuse(&mut self, why: String) {
        self.refused.get_or_insert(why);
    }

    /// Why the setup was refused.
    pub fn refused(&self) -> Option<&str> {
        self.refused.as_deref()
    }

    /// Stores the key batch that this cosigner's own devtool made.
    pub fn set_own_batch(&mut self, batch: Vec<u8>) -> bool {
        if self.own_batch.is_some() || !self.is_batch(&batch) {
            return false;
        }
        self.own_batch = Some(BatchDigest::of(&batch));
        self.batches.insert(self.me, Blob(batch));
        true
    }

    /// Whether this cosigner's key batch exists.
    pub fn has_own_batch(&self) -> bool {
        self.own_batch.is_some()
    }

    /// Every cosigner's key batch in roster order, once all are here.
    pub fn all_batches(&self) -> Option<Vec<(Fingerprint, &[u8])>> {
        self.terms
            .roster
            .iter()
            .map(Card::fingerprint)
            .map(|f| self.batches.get(&f).map(|b| (f, &b.0[..])))
            .collect()
    }

    fn digests(&self) -> Option<Vec<BatchDigest>> {
        let all = self.all_batches()?;
        Some(all.iter().map(|(_, b)| BatchDigest::of(b)).collect())
    }

    /// The coordinator's policy, if it arrived.
    pub fn proposed(&self) -> Option<&[u8]> {
        self.proposed.as_ref().map(|p| &p.0[..])
    }

    /// The verified policy, which may still lack acknowledgements.
    pub fn policy(&self) -> Option<&[u8]> {
        self.policy.as_ref().map(|p| &p.0[..])
    }

    /// The ID of the verified policy.
    pub fn policy_id(&self) -> Option<PolicyId> {
        self.policy().map(PolicyId::of)
    }

    /// Takes `rebuilt`, the policy that this cosigner's own devtool made from
    /// the key batches that each cosigner sent it. The coordinator's policy
    /// must be the same bytes; otherwise the setup is refused for good. The
    /// coordinator itself has no proposal to compare.
    pub fn adopt_policy(&mut self, rebuilt: Vec<u8>) -> bool {
        if self.policy.is_some() || self.refused.is_some() || self.all_batches().is_none() {
            return false;
        }
        let matches = match &self.proposed {
            Some(p) => p.0 == rebuilt,
            None => self.is_coordinator(),
        };
        if !matches {
            self.refuse(
                "the coordinator's policy is not the policy of the key batches that the cosigners sent and the agreed threshold".into(),
            );
            return false;
        }
        let id = PolicyId::of(&rebuilt);
        self.policy = Some(Blob(rebuilt));
        let stray: BTreeSet<Fingerprint> = (self.proposals.iter().map(|p| (p.policy, p.from)))
            .chain(self.copies.iter().map(|c| (c.policy, c.from)))
            .filter(|(policy, _)| *policy != id)
            .map(|(_, from)| from)
            .collect();
        for from in stray {
            self.note_rejection(Reject::OtherPolicy(self.name_of(&from)).to_string());
        }
        self.proposals.retain(|p| p.policy == id);
        self.copies.retain(|c| c.policy == id);
        self.compare_acks();
        self.refused.is_none()
    }

    /// Signs this cosigner's acknowledgement of the verified policy. The caller
    /// has checked this cosigner's own keys in it with devtool.
    pub fn acknowledge(&mut self, who: &Identity) -> Result<Option<PolicyAck>, OsRandomFailed> {
        let (Some(id), Some(digests), None) = (self.policy_id(), self.digests(), &self.refused)
        else {
            return Ok(None);
        };
        let ack = PolicyAck::sign(who, self.terms.id(), id, digests)?;
        self.acks.insert(self.me, ack.clone());
        Ok(Some(ack))
    }

    /// Whether this cosigner has acknowledged.
    pub fn has_acknowledged(&self) -> bool {
        self.acks.contains_key(&self.me)
    }

    /// Refuses the setup if any acknowledgement is for something else than the
    /// verified policy and the key batches it was made from.
    fn compare_acks(&mut self) {
        let (Some(id), Some(digests)) = (self.policy_id(), self.digests()) else {
            return;
        };
        let differs = self
            .acks
            .iter()
            .find(|(_, ack)| ack.policy != id || ack.batches != digests)
            .map(|(who, _)| self.name_of(who));
        if let Some(name) = differs {
            self.refuse(format!(
                "{name} acknowledged a different policy: the coordinator did not send every cosigner the same one"
            ));
        }
    }

    /// Marks the policy as recorded by devtool.
    pub fn set_recorded(&mut self) {
        self.recorded = true;
    }

    /// The policy, only if all n cosigners acknowledged it. Every signature is
    /// checked again, so that this does not rest on earlier steps.
    pub fn acknowledged_policy(&self) -> Result<(&[u8], PolicyId), NotUsable> {
        if let Some(why) = &self.refused {
            return Err(NotUsable::Refused(why.clone()));
        }
        let (Some(policy), Some(digests)) = (self.policy(), self.digests()) else {
            return Err(NotUsable::NoPolicy);
        };
        let id = PolicyId::of(policy);
        let mine = self
            .batches
            .get(&self.me)
            .map(|batch| BatchDigest::of(&batch.0));
        if mine.is_none() || mine != self.own_batch {
            return Err(NotUsable::BadAck(self.name_of(&self.me)));
        }
        let missing: Vec<String> = self
            .terms
            .roster
            .iter()
            .filter(|c| !self.acks.contains_key(&c.fingerprint()))
            .map(|c| c.name().to_owned())
            .collect();
        if !missing.is_empty() {
            return Err(NotUsable::MissingAcks(missing));
        }
        for card in &self.terms.roster {
            let ack = &self.acks[&card.fingerprint()];
            if ack.policy != id || ack.batches != digests || !ack.verify(card, self.terms.id()) {
                return Err(NotUsable::BadAck(card.name().to_owned()));
            }
        }
        Ok((policy, id))
    }

    /// The policy, only if it may be used: to show an address, propose, sign or
    /// finalize. Every such command goes through here.
    pub fn usable_policy(&self) -> Result<(&[u8], PolicyId), NotUsable> {
        let usable = self.acknowledged_policy()?;
        if !self.recorded {
            return Err(NotUsable::NotRecorded);
        }
        Ok(usable)
    }

    /// Where the setup is.
    pub fn phase(&self) -> Phase {
        match self.usable_policy() {
            Ok(_) => Phase::Active,
            Err(NotUsable::Refused(_)) => Phase::Refused,
            Err(NotUsable::NotRecorded) => Phase::Recording,
            Err(NotUsable::MissingAcks(_) | NotUsable::BadAck(_)) => Phase::Acks,
            Err(NotUsable::NoPolicy) if self.all_batches().is_some() => Phase::Policy,
            Err(NotUsable::NoPolicy) => Phase::KeyBatches,
        }
    }

    // ---- Spending --------------------------------------------------------

    fn add_proposal(
        &mut self,
        from: Fingerprint,
        created: u64,
        policy: PolicyId,
        pczt: Vec<u8>,
    ) -> ProposalId {
        let id = ProposalId::of(&pczt);
        if self.proposal(id).is_none() {
            self.proposals.push(Proposal {
                id,
                from,
                created,
                pczt: Blob(pczt),
                policy,
            });
        }
        id
    }

    /// Stores this cosigner's own proposal.
    pub fn add_own_proposal(
        &mut self,
        created: u64,
        pczt: Vec<u8>,
    ) -> Result<ProposalId, NotUsable> {
        let (_, policy) = self.usable_policy()?;
        Ok(self.add_proposal(self.me, created, policy, pczt))
    }

    /// Stores this cosigner's own signed copy.
    pub fn add_own_copy(&mut self, proposal: ProposalId, pczt: Vec<u8>) -> Result<(), NotUsable> {
        let (_, policy) = self.usable_policy()?;
        self.copies.push(SignedCopy {
            proposal,
            from: self.me,
            pczt: Blob(pczt),
            policy,
        });
        Ok(())
    }

    /// Every proposal, oldest first.
    pub fn proposals(&self) -> &[Proposal] {
        &self.proposals
    }

    /// The proposal `id`.
    pub fn proposal(&self, id: ProposalId) -> Option<&Proposal> {
        self.proposals.iter().find(|p| p.id == id)
    }

    /// The signed copies of a proposal.
    pub fn copies(&self, id: ProposalId) -> impl Iterator<Item = &SignedCopy> {
        self.copies.iter().filter(move |c| c.proposal == id)
    }

    /// The copy of a proposal that `who` signed.
    pub fn copy_of(&self, id: ProposalId, who: &Fingerprint) -> Option<&SignedCopy> {
        self.copies(id).find(|c| c.from == *who)
    }

    // ---- Sending ---------------------------------------------------------

    /// Signs `payload` to every other cosigner and puts it in the outbox. Save
    /// the session before depositing anything, so that no sequence number is
    /// used twice.
    pub fn broadcast(
        &mut self,
        from: &Identity,
        kind: Kind,
        created: u64,
        payload: &[u8],
    ) -> Result<(), SealError> {
        let policy = match kind {
            Kind::KeyBatch => PolicyId::NONE,
            _ => self.policy_id().unwrap_or(PolicyId::NONE),
        };
        for to in self.others() {
            self.send(from, to, kind, policy, created, payload)?;
        }
        Ok(())
    }

    /// Signs `payload` to one cosigner. [`Session::broadcast`] is what honest
    /// cosigners use.
    pub fn send(
        &mut self,
        from: &Identity,
        to: Fingerprint,
        kind: Kind,
        policy: PolicyId,
        created: u64,
        payload: &[u8],
    ) -> Result<(), SealError> {
        let session = self.terms.id();
        let network = self.terms.network;
        let peer = self.peers.entry(to).or_default();
        let seq = peer.sent + 1;
        let envelope = Envelope {
            kind,
            network,
            session,
            policy,
            recipient: to,
            seq,
            created,
        };
        let frames = seal(from, &envelope, payload)?;
        peer.sent = seq;
        self.outbox.extend(frames.into_iter().map(|f| Outgoing {
            to,
            frame: Blob(f),
            delivered: false,
        }));
        Ok(())
    }

    /// Sends a signed copy of this cosigner to the others.
    pub fn broadcast_copy(
        &mut self,
        from: &Identity,
        created: u64,
        proposal: ProposalId,
        pczt: &[u8],
    ) -> Result<(), SealError> {
        self.broadcast(
            from,
            Kind::SignedCopy,
            created,
            &encode_signed_copy(proposal, pczt),
        )
    }

    // ---- Reporting -------------------------------------------------------

    /// Remembers what this cosigner reported, for its own `status`.
    pub fn add_own_status(&mut self, status: Status) {
        self.statuses.entry(self.me).or_default().push(status);
    }

    /// Whether the others were told that this cosigner refused.
    pub fn own_refusal_reported(&self) -> bool {
        self.statuses
            .get(&self.me)
            .is_some_and(|l| l.iter().any(|s| s.code == StatusCode::Refused))
    }

    /// The transaction ID that a cosigner reported for a proposal. It is a
    /// claim of that cosigner.
    pub fn reported_txid(&self, id: ProposalId) -> Option<(Fingerprint, String)> {
        self.statuses.iter().find_map(|(who, list)| {
            list.iter()
                .find(|s| s.code == StatusCode::Broadcast && s.proposal == id)
                .map(|s| (*who, hex::encode(&s.txid)))
        })
    }

    /// Cosigners that reported refusing the setup, with their reasons.
    pub fn peer_refusals(&self) -> Vec<(String, String)> {
        self.statuses
            .iter()
            .filter(|(who, _)| **who != self.me)
            .flat_map(|(who, list)| list.iter().map(move |s| (who, s)))
            .filter(|(_, s)| s.code == StatusCode::Refused)
            .map(|(who, s)| (self.name_of(who), s.text.clone()))
            .collect()
    }

    /// Whether the key batch and the acknowledgement of `who` are here.
    pub fn received(&self, who: &Fingerprint) -> (bool, bool) {
        (self.batches.contains_key(who), self.acks.contains_key(who))
    }

    /// Sequence numbers below the highest seen that never arrived: messages
    /// that a server lost or withholds.
    pub fn missing(&self) -> Vec<(String, Vec<u64>)> {
        self.peers
            .iter()
            .filter_map(|(who, peer)| {
                let last = *peer.seen.keys().chain(peer.partial.keys()).max()?;
                let gaps: Vec<u64> = (1..=last)
                    .filter(|s| !peer.seen.contains_key(s))
                    .take(20)
                    .collect();
                (!gaps.is_empty()).then(|| (self.name_of(who), gaps))
            })
            .collect()
    }

    /// The most recent rejections, oldest first.
    pub fn rejections(&self) -> &[String] {
        &self.rejections
    }
}
