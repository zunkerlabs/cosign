//! One threshold wallet's state on the channel: who the cosigners are, what
//! arrived from each, what each signed, and whether the policy may be used.
//! SPEC.md sections 4, 7 and 8.
//!
//! Nothing here reads a clock, a file or the network, so every rule can be
//! tested directly.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::channel::PAYLOAD_TYPE;
use crate::composite::{OsRandomFailed, SIGNATURE_LEN};
use crate::frame::{payload_hash, seal, Envelope, Frame, Network, SealError, MAX_PAYLOAD};
use crate::identity::{valid_name, Card, Fingerprint, Identity};
use crate::message::{
    decode_signed_copy, encode_signed_copy, BatchDigest, Evidence, Kind, PolicyAck, ProposalId,
    Ready, Refuse, RefuseReason, Status, MAX_EVIDENCE, MAX_TEXT,
};
use crate::multisig::{DevtoolConfig, DEVTOOL_COMMIT};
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
/// The largest key batch or policy, well above devtool's largest. It is below
/// one chunk, so that each of these messages is one frame, which can be shown
/// to others as evidence.
pub const MAX_SETUP_BYTES: usize = 128 * 1024;
/// The largest PCZT in a proposal or a signed copy. A transaction over 100000
/// bytes is not relayed; a PCZT of one is a few times larger.
pub const MAX_PCZT: usize = 512 * 1024;
/// Incomplete messages held per sender.
pub const MAX_PARTIAL: usize = 4;
/// Proposals held per sender.
pub const MAX_PROPOSALS: usize = 16;
/// Signed copies held per sender.
pub const MAX_COPIES: usize = 64;
/// Status messages held per sender.
pub const MAX_STATUSES: usize = 64;
/// Bytes of proposals, signed copies and incomplete messages held per sender.
pub const MAX_SENDER_BYTES: usize = 4 * 1024 * 1024;
/// Bytes of proposals, signed copies, incomplete messages and outgoing frames
/// held per wallet. `session.json` stores them as hex, so it stays below
/// about twice this, and [`crate::store::MAX_SESSION_JSON`].
pub const MAX_STORED_BYTES: usize = 32 * 1024 * 1024;
/// Sequence numbers held above the highest number below which every message
/// arrived.
const MAX_SEEN_AHEAD: usize = 4096;
/// Refusals kept per cosigner.
const MAX_PEER_REFUSALS: usize = 8;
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
    /// Two cosigners have the same name, signing key, mailbox or KEM key.
    #[error("two cosigners have the same name, signing key, mailbox or KEM key")]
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
            || !distinct(
                self.roster
                    .iter()
                    .map(|c| &c.kem_key().as_bytes()[..])
                    .collect(),
            )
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

    /// The session ID. It also covers the Post payload type and the pinned
    /// devtool commit, so that incompatible builds are in different sessions
    /// from the start.
    pub fn id(&self) -> SessionId {
        let name = self.name.as_bytes();
        let len = |n: usize| u8::try_from(n).expect("checked: at most 32");
        let code = hex::decode(&self.code).expect("checked: hexadecimal");
        let devtool = hex::decode(DEVTOOL_COMMIT).expect("a constant commit ID");
        let fingerprints: Vec<u8> = self.roster.iter().flat_map(|c| c.fingerprint().0).collect();
        SessionId(hash(
            b"ZCosignSession_3",
            &[
                &[self.network.to_byte(), len(name.len())],
                name,
                &[self.required, len(self.roster.len())],
                &self.keys.to_le_bytes(),
                &PAYLOAD_TYPE.to_le_bytes(),
                &devtool,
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

    /// The fingerprints, in roster order.
    pub fn fingerprints(&self) -> Vec<Fingerprint> {
        self.roster.iter().map(Card::fingerprint).collect()
    }

    fn index(&self, who: &Fingerprint) -> Option<usize> {
        self.roster.iter().position(|c| c.fingerprint() == *who)
    }

    fn name_of(&self, who: &Fingerprint) -> String {
        self.card(who)
            .map_or_else(|| who.short(), |c| c.name().to_owned())
    }
}

/// Why a frame was not accepted. Except for evidence of equivocation, none of
/// these changes what is already stored.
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
    /// The message, with what is stored, proves that someone equivocated.
    #[error("{0} sent a second, different {1:?}: equivocation")]
    Equivocation(String, Kind),
    /// A limit on stored messages was reached.
    #[error("rejected a message of {0}: {1}")]
    Full(String, String),
    /// This wallet refused the setup; it takes no more messages but refusals.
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
    /// devtool has not recorded the policy, or this cosigner has not said Ready.
    #[error("the policy is acknowledged by all, but devtool has not recorded it yet")]
    NotRecorded,
    /// Ready statements are missing or differ.
    #[error("not every cosigner has said that it holds the same acknowledgements; waiting for: {}", .0.join(", "))]
    NotReady(Vec<String>),
    /// A cosigner was caught equivocating: no new address is shown.
    #[error("{0} equivocated, so no address of this wallet is shown. Coins already in it can still be spent")]
    Equivocated(String),
    /// A cosigner refused: no new address is shown.
    #[error("{0} refused this wallet, so no address of it is shown. Talk to the other cosigners")]
    PeerRefused(String),
    /// The wallet holds as many messages as it may.
    #[error("this wallet stores the most messages it may ({0}); remove old proposals")]
    Full(String),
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
    /// Waiting for the Ready statements of the others.
    Ready,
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
    /// Every message numbered up to this one arrived.
    #[serde(default)]
    floor: u64,
    /// Complete messages from it above `floor`: sequence number to payload hash.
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
    /// What it carries.
    #[serde(default)]
    pub kind: Option<Kind>,
    /// The proposal it is about, if any.
    #[serde(default)]
    pub proposal: Option<ProposalId>,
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

/// Why this cosigner refused the setup.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Refusal {
    /// The reason that goes to the others.
    pub reason: RefuseReason,
    /// The cosigner it names.
    pub accused: Option<Fingerprint>,
    /// Details for this user only; never sent.
    pub detail: String,
    evidence: Vec<Evidence>,
    announced: bool,
}

/// A cosigner caught equivocating, with the two messages that show it.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Caught {
    evidence: Vec<Evidence>,
    announced: bool,
}

/// Signed statements of each cosigner, as far as they can contradict one
/// another: what it acknowledged, and the setup frames it sent.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Pool {
    /// Distinct acknowledgement statements, at most two per signer.
    acks: BTreeMap<Fingerprint, Vec<PolicyAck>>,
    /// Single-frame key batches and policies, at most two distinct per signer and kind.
    frames: BTreeMap<Fingerprint, Vec<Blob>>,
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
    #[serde(default)]
    readys: BTreeMap<Fingerprint, Ready>,
    refused: Option<Refusal>,
    #[serde(default)]
    pool: Pool,
    #[serde(default)]
    caught: BTreeMap<Fingerprint, Caught>,
    #[serde(default)]
    peer_refusals: BTreeMap<Fingerprint, Vec<(RefuseReason, Option<Fingerprint>)>>,
    peers: BTreeMap<Fingerprint, Peer>,
    /// Every frame sent and not yet confirmed, so that it can be sent again.
    pub outbox: Vec<Outgoing>,
    proposals: Vec<Proposal>,
    copies: Vec<SignedCopy>,
    statuses: BTreeMap<Fingerprint, Vec<Status>>,
    rejections: Vec<String>,
}

/// The key batch's name, if `bytes` is a devtool key batch (`ZPQM`, version 1,
/// type 2) for `network`.
fn batch_name(bytes: &[u8], network: Network) -> Option<&str> {
    let rest = bytes.strip_prefix(b"ZPQM\x01\x02")?;
    let (&net, rest) = rest.split_first()?;
    // A name is a CompactSize length, one byte below 0xFD, and 1 to 32 bytes.
    let (&len, rest) = rest.split_first()?;
    let len = usize::from(len);
    if net != network.to_byte() || !(1..=32).contains(&len) {
        return None;
    }
    std::str::from_utf8(rest.get(..len)?).ok()
}

/// The largest payload of a message of `kind` in a wallet of `n` cosigners.
fn max_total(kind: Kind, n: usize) -> usize {
    let ack = 32 + 32 * n + SIGNATURE_LEN;
    match kind {
        Kind::KeyBatch | Kind::PolicyProposal => MAX_SETUP_BYTES,
        Kind::PolicyAck => ack,
        Kind::Ready => 32 + n * ack + SIGNATURE_LEN,
        Kind::PcztProposal => MAX_PCZT,
        Kind::SignedCopy => 32 + MAX_PCZT,
        Kind::Status => 65 + MAX_TEXT,
        Kind::Refuse => MAX_PAYLOAD,
    }
}

/// The payload of a whole single-frame message.
fn single(frame: &Frame<'_>) -> Option<Vec<u8>> {
    (frame.header.count == 1 && payload_hash(frame.chunk) == frame.header.payload_hash)
        .then(|| frame.chunk.to_vec())
}

impl Session {
    /// A new session of `me` under `terms`.
    pub fn new(terms: Terms, me: Fingerprint, devtool: DevtoolConfig) -> Result<Self, TermsError> {
        let terms = terms.checked()?;
        if terms.card(&me).is_none() {
            return Err(TermsError::Coordinator);
        }
        let peers = terms
            .fingerprints()
            .into_iter()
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
            readys: BTreeMap::new(),
            refused: None,
            pool: Pool::default(),
            caught: BTreeMap::new(),
            peer_refusals: BTreeMap::new(),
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
        // A refused setup still takes refusals: their evidence names cheaters.
        if self.refused.is_some() && h.kind != Kind::Refuse {
            return Err(Reject::SetupRefused);
        }
        let total = usize::try_from(h.total).expect("at most MAX_PAYLOAD");
        if total > max_total(h.kind, self.terms.roster.len()) {
            return Err(Reject::BadBody(name, h.kind));
        }

        let peer = self
            .peers
            .get(&sender)
            .expect("every other member has an entry");
        if h.seq <= peer.floor {
            return Err(Reject::Replay(name, h.seq));
        }
        if let Some(seen) = peer.seen.get(&h.seq) {
            return Err(if seen.0 == h.payload_hash {
                Reject::Replay(name, h.seq)
            } else {
                Reject::ReusedSeq(name, h.seq)
            });
        }
        if !peer.partial.contains_key(&h.seq) {
            if peer.partial.len() >= MAX_PARTIAL {
                return Err(Reject::Full(
                    name,
                    format!("{MAX_PARTIAL} incomplete messages are held"),
                ));
            }
            if peer.seen.len() >= MAX_SEEN_AHEAD {
                return Err(Reject::Full(
                    name,
                    "too many messages arrived out of order".into(),
                ));
            }
            self.budget(&sender, &name, total)?;
        }
        let peer = self.peers.get_mut(&sender).expect("checked");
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
        while peer.seen.remove(&(peer.floor + 1)).is_some() {
            peer.floor += 1;
        }
        let payload: Vec<u8> = done.chunks.into_values().flat_map(|c| c.0).collect();
        if payload_hash(&payload)[..] != done.hash.0[..] {
            return Err(Reject::BadBody(name, done.kind));
        }
        // A setup message is one frame, and that frame is evidence of what its
        // sender said.
        let raw = (done.count == 1).then(|| bytes.to_vec());
        self.accept_message(
            sender,
            name,
            done.kind,
            done.policy,
            done.created,
            payload,
            raw,
        )?;
        Ok(Some(done.kind))
    }

    /// Fails if `total` more bytes from `sender` would pass a storage limit.
    fn budget(&self, sender: &Fingerprint, name: &str, total: usize) -> Result<(), Reject> {
        if self.sender_bytes(sender) + total > MAX_SENDER_BYTES {
            return Err(Reject::Full(
                name.to_owned(),
                format!("it already has {MAX_SENDER_BYTES} bytes of messages stored here"),
            ));
        }
        if self.stored_bytes() + total > MAX_STORED_BYTES {
            return Err(Reject::Full(
                name.to_owned(),
                format!("this wallet already stores {MAX_STORED_BYTES} bytes of messages"),
            ));
        }
        Ok(())
    }

    /// Bytes of proposals, signed copies and incomplete messages of `who`.
    pub fn sender_bytes(&self, who: &Fingerprint) -> usize {
        let proposals = self.proposals.iter().filter(|p| p.from == *who);
        let copies = self.copies.iter().filter(|c| c.from == *who);
        let partial = self.peers.get(who).map_or(0, |p| {
            p.partial.values().map(|m| m.total as usize).sum::<usize>()
        });
        proposals.map(|p| p.pczt.0.len()).sum::<usize>()
            + copies.map(|c| c.pczt.0.len()).sum::<usize>()
            + partial
    }

    /// Bytes of everything this wallet stores that can grow: proposals, signed
    /// copies, incomplete messages and outgoing frames.
    pub fn stored_bytes(&self) -> usize {
        let partial: usize = self
            .peers
            .values()
            .flat_map(|p| p.partial.values())
            .map(|m| m.total as usize)
            .sum();
        self.proposals.iter().map(|p| p.pczt.0.len()).sum::<usize>()
            + self.copies.iter().map(|c| c.pczt.0.len()).sum::<usize>()
            + self.outbox.iter().map(|o| o.frame.0.len()).sum::<usize>()
            + partial
    }

    #[allow(clippy::too_many_arguments)]
    fn accept_message(
        &mut self,
        from: Fingerprint,
        name: String,
        kind: Kind,
        policy: PolicyId,
        created: u64,
        payload: Vec<u8>,
        raw: Option<Vec<u8>>,
    ) -> Result<(), Reject> {
        let bad = || Reject::BadBody(name.clone(), kind);
        // A key batch exists before the policy does; most later messages name it.
        match kind {
            Kind::KeyBatch if policy != PolicyId::NONE => return Err(bad()),
            Kind::KeyBatch | Kind::Refuse => {}
            _ if policy == PolicyId::NONE => return Err(bad()),
            _ => {}
        }
        let n = self.terms.roster.len();
        match kind {
            Kind::KeyBatch => {
                let raw = raw.ok_or_else(bad)?;
                let card = self.terms.card(&from).ok_or_else(bad)?;
                if batch_name(&payload, self.terms.network) != Some(card.name()) {
                    self.refuse(
                        RefuseReason::InvalidBatch,
                        Some(from),
                        vec![Evidence::Frame(raw)],
                        String::new(),
                    );
                    return Err(bad());
                }
                self.pool_frame(raw);
                match self.batches.get(&from) {
                    None => {
                        self.batches.insert(from, Blob(payload));
                    }
                    Some(old) if old.0 == payload => {}
                    Some(_) => return Err(Reject::Equivocation(name, kind)),
                }
            }
            Kind::PolicyProposal => {
                if from != self.terms.coordinator {
                    return Err(Reject::NotCoordinator(name));
                }
                if PolicyId::of(&payload) != policy {
                    return Err(bad());
                }
                self.pool_frame(raw.ok_or_else(bad)?);
                match &self.proposed {
                    None => self.proposed = Some(Blob(payload)),
                    Some(old) if old.0 == payload => {}
                    Some(_) => return Err(Reject::Equivocation(name, kind)),
                }
            }
            Kind::PolicyAck => {
                let ack = PolicyAck::decode(&payload, n).ok_or_else(bad)?;
                let card = self.terms.card(&from).ok_or_else(bad)?;
                if ack.policy != policy || !ack.verify(card, self.terms.id()) {
                    return Err(bad());
                }
                self.pool_ack(from, ack.clone());
                match self.acks.get(&from) {
                    Some(old) if !old.same_statement(&ack) => {
                        return Err(Reject::Equivocation(name, kind))
                    }
                    Some(_) => {}
                    None => {
                        self.acks.insert(from, ack);
                        self.compare_acks();
                    }
                }
            }
            Kind::Ready => {
                let ready = Ready::decode(&payload, n).ok_or_else(bad)?;
                let card = self.terms.card(&from).ok_or_else(bad)?;
                if ready.policy != policy
                    || !ready.verify(card, self.terms.id(), &self.terms.roster)
                {
                    return Err(bad());
                }
                for (who, ack) in self.terms.fingerprints().into_iter().zip(&ready.acks) {
                    self.pool_ack(who, ack.clone());
                }
                if self.policy_id().is_some_and(|own| own != ready.policy) {
                    return Err(Reject::OtherPolicy(name));
                }
                let transcript = |r: &Ready| {
                    Ready::transcript(
                        self.terms.id(),
                        &self.terms.fingerprints(),
                        r.policy,
                        &r.acks,
                    )
                };
                match self.readys.get(&from) {
                    Some(old) if transcript(old) != transcript(&ready) => {
                        return Err(Reject::Conflict(name, kind))
                    }
                    Some(_) => {}
                    None => {
                        self.readys.insert(from, ready);
                    }
                }
            }
            Kind::Refuse => {
                let refuse = Refuse::decode(&payload, n).ok_or_else(bad)?;
                if refuse
                    .accused
                    .is_some_and(|a| self.terms.card(&a).is_none())
                    || !refuse.evidence.iter().all(|e| self.check_evidence(e))
                {
                    return Err(bad());
                }
                for item in refuse.evidence {
                    self.absorb(item);
                }
                let list = self.peer_refusals.entry(from).or_default();
                let entry = (refuse.reason, refuse.accused);
                if !list.contains(&entry) && list.len() < MAX_PEER_REFUSALS {
                    list.push(entry);
                }
            }
            Kind::PcztProposal => {
                self.same_policy(policy, &name)?;
                if self.proposals.iter().filter(|p| p.from == from).count() >= MAX_PROPOSALS {
                    return Err(Reject::Full(
                        name,
                        format!("it has {MAX_PROPOSALS} proposals stored here"),
                    ));
                }
                self.add_proposal(from, created, policy, payload);
            }
            Kind::SignedCopy => {
                self.same_policy(policy, &name)?;
                let (proposal, pczt) = decode_signed_copy(&payload).ok_or_else(bad)?;
                if self.copies.iter().filter(|c| c.from == from).count() >= MAX_COPIES {
                    return Err(Reject::Full(
                        name,
                        format!("it has {MAX_COPIES} signed copies stored here"),
                    ));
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
                // A status needs the policy and names a proposal of it.
                if self.policy_id() != Some(policy) {
                    return Err(Reject::OtherPolicy(name));
                }
                let status = Status::decode(&payload).ok_or_else(bad)?;
                if self.proposal(status.proposal).is_none() {
                    return Err(bad());
                }
                let list = self.statuses.entry(from).or_default();
                if list.len() >= MAX_STATUSES {
                    return Err(Reject::Full(
                        name,
                        format!("it has {MAX_STATUSES} status messages stored here"),
                    ));
                }
                list.push(status);
            }
        }
        Ok(())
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

    // ---- Evidence --------------------------------------------------------

    /// Whether a piece of evidence is what it claims: signed by a cosigner of
    /// this session. It need not be addressed to this cosigner.
    fn check_evidence(&self, item: &Evidence) -> bool {
        let session = self.terms.id();
        match item {
            Evidence::Ack(who, ack) => self.terms.card(who).is_some_and(|c| {
                ack.batches.len() == self.terms.roster.len() && ack.verify(c, session)
            }),
            Evidence::Ready(who, ready) => self
                .terms
                .card(who)
                .is_some_and(|c| ready.verify(c, session, &self.terms.roster)),
            Evidence::Frame(raw) => Frame::parse(raw).is_some_and(|f| {
                matches!(f.header.kind, Kind::KeyBatch | Kind::PolicyProposal)
                    && f.header.network == self.terms.network
                    && f.header.session == session
                    && single(&f).is_some()
                    && self
                        .terms
                        .card(&f.header.sender)
                        .is_some_and(|c| f.verify(c))
            }),
        }
    }

    /// Adds checked evidence to what this cosigner knows.
    fn absorb(&mut self, item: Evidence) {
        match item {
            Evidence::Ack(who, ack) => self.pool_ack(who, ack),
            Evidence::Ready(_, ready) => {
                for (who, ack) in self.terms.fingerprints().into_iter().zip(ready.acks) {
                    self.pool_ack(who, ack);
                }
            }
            Evidence::Frame(raw) => self.pool_frame(raw),
        }
    }

    /// Keeps a verified acknowledgement of `who` if it states something new.
    fn pool_ack(&mut self, who: Fingerprint, ack: PolicyAck) {
        let list = self.pool.acks.entry(who).or_default();
        if list.len() < 2 && !list.iter().any(|a| a.same_statement(&ack)) {
            list.push(ack);
            self.detect(who);
        }
    }

    /// Keeps a verified single setup frame if it says something new.
    fn pool_frame(&mut self, raw: Vec<u8>) {
        let Some(frame) = Frame::parse(&raw) else {
            return;
        };
        let (who, kind, digest) = (
            frame.header.sender,
            frame.header.kind,
            frame.header.payload_hash,
        );
        let list = self.pool.frames.entry(who).or_default();
        let known: Vec<(Kind, [u8; 32])> = list
            .iter()
            .filter_map(|b| Frame::parse(&b.0).map(|f| (f.header.kind, f.header.payload_hash)))
            .collect();
        let of_kind = known.iter().filter(|(k, _)| *k == kind).count();
        if of_kind < 2 && !known.contains(&(kind, digest)) {
            list.push(Blob(raw));
            self.detect(who);
        }
    }

    /// Two signed statements of `who` that cannot both be honest, if known.
    fn proof(&self, who: &Fingerprint) -> Option<Vec<Evidence>> {
        let acks = self.pool.acks.get(who).map_or(&[][..], |v| &v[..]);
        if let [a, b, ..] = acks {
            if !a.same_statement(b) {
                return Some(vec![
                    Evidence::Ack(*who, a.clone()),
                    Evidence::Ack(*who, b.clone()),
                ]);
            }
        }
        let frames: Vec<(&Blob, Kind, Vec<u8>)> = self
            .pool
            .frames
            .get(who)
            .into_iter()
            .flatten()
            .filter_map(|b| {
                let f = Frame::parse(&b.0)?;
                Some((b, f.header.kind, single(&f)?))
            })
            .collect();
        for (i, (a, kind_a, payload_a)) in frames.iter().enumerate() {
            for (b, kind_b, payload_b) in &frames[i + 1..] {
                if kind_a == kind_b && payload_a != payload_b {
                    return Some(vec![
                        Evidence::Frame(a.0.clone()),
                        Evidence::Frame(b.0.clone()),
                    ]);
                }
            }
        }
        let index = self.terms.index(who)?;
        for (blob, kind, payload) in &frames {
            for ack in acks {
                let contradicts = match kind {
                    Kind::KeyBatch => ack.batches.get(index) != Some(&BatchDigest::of(payload)),
                    Kind::PolicyProposal => ack.policy != PolicyId::of(payload),
                    _ => false,
                };
                if contradicts {
                    return Some(vec![
                        Evidence::Frame(blob.0.clone()),
                        Evidence::Ack(*who, ack.clone()),
                    ]);
                }
            }
        }
        None
    }

    /// Records `who` as caught if its statements contradict each other. Before
    /// this cosigner said Ready, that ends the setup.
    fn detect(&mut self, who: Fingerprint) {
        if self.caught.contains_key(&who) {
            return;
        }
        if let Some(evidence) = self.proof(&who) {
            self.caught.insert(
                who,
                Caught {
                    evidence: evidence.clone(),
                    announced: false,
                },
            );
            self.refuse(
                RefuseReason::Equivocation,
                Some(who),
                evidence,
                String::new(),
            );
        }
    }

    /// The cosigners caught equivocating, by name.
    pub fn caught(&self) -> Vec<String> {
        self.caught.keys().map(|w| self.name_of(w)).collect()
    }

    // ---- The policy ------------------------------------------------------

    /// Refuses this setup for good. The first reason stays. Once this
    /// cosigner said Ready it never refuses: every cosigner may then rely on
    /// its signature, and one cheater must not lock the funds.
    pub fn refuse(
        &mut self,
        reason: RefuseReason,
        accused: Option<Fingerprint>,
        mut evidence: Vec<Evidence>,
        detail: String,
    ) {
        if self.refused.is_some() || self.said_ready() {
            return;
        }
        evidence.truncate(MAX_EVIDENCE);
        // Keep the evidence within one message.
        while Refuse::too_large(reason, accused, &evidence) {
            evidence.pop();
        }
        self.refused = Some(Refusal {
            reason,
            accused,
            detail,
            evidence,
            announced: false,
        });
    }

    /// Why the setup was refused, in words.
    pub fn refused(&self) -> Option<String> {
        self.refused.as_ref().map(|r| {
            let accused = r.accused.map(|a| self.name_of(&a)).unwrap_or_default();
            let mut text = r.reason.describe(&accused);
            if !r.detail.is_empty() {
                text = format!("{text} ({})", r.detail);
            }
            text
        })
    }

    /// The refusal, if any.
    pub fn refusal(&self) -> Option<&Refusal> {
        self.refused.as_ref()
    }

    /// Stores the key batch that this cosigner's own devtool made.
    pub fn set_own_batch(&mut self, batch: Vec<u8>) -> bool {
        let own_name = self.terms.card(&self.me).map(|c| c.name().to_owned());
        if self.own_batch.is_some()
            || batch_name(&batch, self.terms.network).map(str::to_owned) != own_name
        {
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
            .fingerprints()
            .into_iter()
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

    /// The coordinator's policy frame, as evidence.
    fn proposal_frame(&self) -> Option<Evidence> {
        let frames = self.pool.frames.get(&self.terms.coordinator)?;
        let wanted = payload_hash(self.proposed()?);
        frames
            .iter()
            .find(|b| {
                Frame::parse(&b.0).is_some_and(|f| {
                    f.header.kind == Kind::PolicyProposal && f.header.payload_hash == wanted
                })
            })
            .map(|b| Evidence::Frame(b.0.clone()))
    }

    /// The key batch frame that `who` sent here, as evidence.
    fn batch_frame(&self, who: &Fingerprint) -> Option<Evidence> {
        let wanted = payload_hash(&self.batches.get(who)?.0);
        let frames = self.pool.frames.get(who)?;
        frames
            .iter()
            .find(|b| {
                Frame::parse(&b.0).is_some_and(|f| {
                    f.header.kind == Kind::KeyBatch && f.header.payload_hash == wanted
                })
            })
            .map(|b| Evidence::Frame(b.0.clone()))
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
            let evidence = self.proposal_frame().into_iter().collect();
            self.refuse(RefuseReason::PolicyMismatch, None, evidence, String::new());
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
        self.readys.retain(|_, r| r.policy == id);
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
        self.pool_ack(self.me, ack.clone());
        Ok(Some(ack))
    }

    /// Whether this cosigner has acknowledged.
    pub fn has_acknowledged(&self) -> bool {
        self.acks.contains_key(&self.me)
    }

    /// Refuses the setup if any acknowledgement is for something else than the
    /// verified policy and the key batches it was made from. The evidence is
    /// that acknowledgement, and the batches it disputes as they came here.
    fn compare_acks(&mut self) {
        let (Some(id), Some(digests)) = (self.policy_id(), self.digests()) else {
            return;
        };
        let Some((who, ack)) = self
            .acks
            .iter()
            .find(|(_, ack)| ack.policy != id || ack.batches != digests)
            .map(|(w, a)| (*w, a.clone()))
        else {
            return;
        };
        let mut evidence = vec![Evidence::Ack(who, ack.clone())];
        if let Some(own) = self.acks.get(&self.me) {
            evidence.push(Evidence::Ack(self.me, own.clone()));
        }
        for (owner, (theirs, ours)) in self
            .terms
            .fingerprints()
            .iter()
            .zip(ack.batches.iter().zip(&digests))
        {
            if theirs != ours {
                evidence.extend(self.batch_frame(owner));
                if let Some(a) = self.acks.get(owner).filter(|_| *owner != self.me) {
                    evidence.push(Evidence::Ack(*owner, a.clone()));
                }
            }
        }
        if ack.policy != id {
            evidence.extend(self.proposal_frame());
        }
        self.refuse(
            RefuseReason::AckMismatch,
            Some(who),
            evidence,
            String::new(),
        );
    }

    /// Marks the policy as recorded by devtool.
    pub fn set_recorded(&mut self) {
        self.recorded = true;
    }

    /// Whether devtool recorded the policy.
    pub fn is_recorded(&self) -> bool {
        self.recorded
    }

    /// Whether this cosigner sent its Ready statement.
    pub fn said_ready(&self) -> bool {
        self.readys.contains_key(&self.me)
    }

    /// The policy, only if all n cosigners acknowledged it. Every signature is
    /// checked again, so that this does not rest on earlier steps.
    pub fn acknowledged_policy(&self) -> Result<(&[u8], PolicyId), NotUsable> {
        if let Some(why) = self.refused() {
            return Err(NotUsable::Refused(why));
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

    /// Signs this cosigner's Ready statement, once devtool recorded the policy:
    /// that it holds these n acknowledgements. From then on it never refuses.
    pub fn make_ready(&mut self, who: &Identity) -> Result<Option<Ready>, OsRandomFailed> {
        if !self.recorded || self.said_ready() {
            return Ok(None);
        }
        let Ok((_, id)) = self.acknowledged_policy() else {
            return Ok(None);
        };
        let acks = self
            .terms
            .fingerprints()
            .iter()
            .map(|f| self.acks[f].clone())
            .collect();
        let ready = Ready::sign(who, self.terms.id(), &self.terms.fingerprints(), id, acks)?;
        self.readys.insert(self.me, ready.clone());
        Ok(Some(ready))
    }

    /// The policy, if this cosigner may sign with it and finalize: all n
    /// acknowledged, devtool recorded it, and this cosigner said Ready. A
    /// cheater caught later changes nothing here, so that coins in the wallet
    /// can always leave it.
    pub fn signing_policy(&self) -> Result<(&[u8], PolicyId), NotUsable> {
        let usable = self.acknowledged_policy()?;
        if !self.recorded || !self.said_ready() {
            return Err(NotUsable::NotRecorded);
        }
        Ok(usable)
    }

    /// The policy, only if every cosigner said Ready over the same
    /// acknowledgements as this one: to propose. Every other command that
    /// needs the policy goes through here or [`Session::signing_policy`].
    pub fn usable_policy(&self) -> Result<(&[u8], PolicyId), NotUsable> {
        let (policy, id) = self.signing_policy()?;
        let roster = self.terms.fingerprints();
        let own = &self.readys[&self.me];
        let transcript = |r: &Ready| Ready::transcript(self.terms.id(), &roster, r.policy, &r.acks);
        let expected = transcript(own);
        let waiting: Vec<String> = roster
            .iter()
            .filter(|f| {
                self.readys
                    .get(f)
                    .is_none_or(|r| r.policy != id || transcript(r) != expected)
            })
            .map(|f| self.name_of(f))
            .collect();
        if !waiting.is_empty() {
            return Err(NotUsable::NotReady(waiting));
        }
        Ok((policy, id))
    }

    /// The policy, only if an address of it may be shown: every cosigner said
    /// Ready, no cosigner was caught equivocating, and none refused.
    pub fn address_policy(&self) -> Result<(&[u8], PolicyId), NotUsable> {
        let usable = self.usable_policy()?;
        if let Some(who) = self.caught.keys().next() {
            return Err(NotUsable::Equivocated(self.name_of(who)));
        }
        if let Some(who) = self.peer_refusals.keys().next() {
            return Err(NotUsable::PeerRefused(self.name_of(who)));
        }
        Ok(usable)
    }

    /// Where the setup is.
    pub fn phase(&self) -> Phase {
        match self.usable_policy() {
            Ok(_) => Phase::Active,
            Err(NotUsable::Refused(_)) => Phase::Refused,
            Err(NotUsable::NotRecorded) => Phase::Recording,
            Err(NotUsable::NotReady(_)) => Phase::Ready,
            Err(NotUsable::MissingAcks(_) | NotUsable::BadAck(_)) => Phase::Acks,
            Err(NotUsable::NoPolicy) if self.all_batches().is_some() => Phase::Policy,
            Err(_) => Phase::KeyBatches,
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

    fn own_room(&self, bytes: usize) -> Result<(), NotUsable> {
        if bytes > MAX_PCZT || self.stored_bytes() + bytes * self.peers.len() > MAX_STORED_BYTES {
            return Err(NotUsable::Full(format!("{MAX_STORED_BYTES} bytes")));
        }
        Ok(())
    }

    /// Stores this cosigner's own proposal.
    pub fn add_own_proposal(
        &mut self,
        created: u64,
        pczt: Vec<u8>,
    ) -> Result<ProposalId, NotUsable> {
        let (_, policy) = self.usable_policy()?;
        self.own_room(pczt.len())?;
        Ok(self.add_proposal(self.me, created, policy, pczt))
    }

    /// Stores this cosigner's own signed copy.
    pub fn add_own_copy(&mut self, proposal: ProposalId, pczt: Vec<u8>) -> Result<(), NotUsable> {
        let (_, policy) = self.signing_policy()?;
        self.own_room(pczt.len())?;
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
        let proposal = match kind {
            Kind::PcztProposal => Some(ProposalId::of(payload)),
            Kind::SignedCopy => decode_signed_copy(payload).map(|(p, _)| p),
            Kind::Status => Status::decode(payload).map(|s| s.proposal),
            _ => None,
        };
        self.outbox.extend(frames.into_iter().map(|f| Outgoing {
            to,
            frame: Blob(f),
            delivered: false,
            kind: Some(kind),
            proposal,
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

    /// Sends this cosigner's refusal, and an accusation for each cosigner
    /// caught equivocating, each once, with its evidence.
    pub fn announce(&mut self, from: &Identity, created: u64) -> Result<(), SealError> {
        if let Some(r) = self.refused.as_ref().filter(|r| !r.announced) {
            let refuse = Refuse {
                reason: r.reason,
                accused: r.accused,
                evidence: r.evidence.clone(),
            };
            self.broadcast(from, Kind::Refuse, created, &refuse.encode())?;
            let r = self.refused.as_mut().expect("just read");
            r.announced = true;
            if r.reason == RefuseReason::Equivocation {
                if let Some(c) = r.accused.and_then(|a| self.caught.get_mut(&a)) {
                    c.announced = true;
                }
            }
        }
        let due: Vec<(Fingerprint, Vec<Evidence>)> = self
            .caught
            .iter()
            .filter(|(_, c)| !c.announced)
            .map(|(w, c)| (*w, c.evidence.clone()))
            .collect();
        for (who, evidence) in due {
            let refuse = Refuse {
                reason: RefuseReason::Equivocation,
                accused: Some(who),
                evidence,
            };
            self.broadcast(from, Kind::Refuse, created, &refuse.encode())?;
            self.caught.get_mut(&who).expect("listed").announced = true;
        }
        Ok(())
    }

    /// Drops delivered frames whose recipient has shown it has them: setup
    /// messages once it said Ready (which needs them all), a proposal once it
    /// signed it, and everything about a proposal once it was submitted.
    pub fn prune_outbox(&mut self) {
        let submitted: BTreeSet<ProposalId> = self
            .statuses
            .values()
            .flatten()
            .map(|s| s.proposal)
            .collect();
        let confirmed: Vec<bool> = self
            .outbox
            .iter()
            .map(|o| {
                let done = |p: &Option<ProposalId>| p.is_some_and(|p| submitted.contains(&p));
                o.delivered
                    && match o.kind {
                        Some(Kind::KeyBatch | Kind::PolicyProposal | Kind::PolicyAck) => {
                            self.readys.contains_key(&o.to)
                        }
                        Some(Kind::PcztProposal) => {
                            done(&o.proposal)
                                || o.proposal.is_some_and(|p| self.copy_of(p, &o.to).is_some())
                        }
                        Some(Kind::SignedCopy | Kind::Status) => done(&o.proposal),
                        _ => false,
                    }
            })
            .collect();
        let mut keep = confirmed.into_iter().map(|c| !c);
        self.outbox.retain(|_| keep.next().expect("one per frame"));
    }

    // ---- Reporting -------------------------------------------------------

    /// Remembers what this cosigner reported, for its own `status`.
    pub fn add_own_status(&mut self, status: Status) {
        self.statuses.entry(self.me).or_default().push(status);
    }

    /// The transaction ID that a cosigner reported for a proposal. It is a
    /// claim of that cosigner.
    pub fn reported_txid(&self, id: ProposalId) -> Option<(Fingerprint, String)> {
        self.statuses.iter().find_map(|(who, list)| {
            list.iter()
                .find(|s| s.proposal == id)
                .map(|s| (*who, hex::encode(&s.txid)))
        })
    }

    /// Cosigners that refused the setup or accused someone, with what they said.
    pub fn peer_refusals(&self) -> Vec<(String, String)> {
        self.peer_refusals
            .iter()
            .flat_map(|(who, list)| list.iter().map(move |r| (who, r)))
            .map(|(who, (reason, accused))| {
                let accused = accused.map(|a| self.name_of(&a)).unwrap_or_default();
                (self.name_of(who), reason.describe(&accused))
            })
            .collect()
    }

    /// Whether the key batch and the acknowledgement of `who` are here.
    pub fn received(&self, who: &Fingerprint) -> (bool, bool) {
        (self.batches.contains_key(who), self.acks.contains_key(who))
    }

    /// Whether the Ready statement of `who` is here.
    pub fn has_ready(&self, who: &Fingerprint) -> bool {
        self.readys.contains_key(who)
    }

    /// Sequence numbers below the highest seen that never arrived: messages
    /// that a server lost or withholds.
    pub fn missing(&self) -> Vec<(String, Vec<u64>)> {
        self.peers
            .iter()
            .filter_map(|(who, peer)| {
                let last = *peer.seen.keys().chain(peer.partial.keys()).max()?;
                let gaps: Vec<u64> = (peer.floor + 1..=last)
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
