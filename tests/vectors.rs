//! Known answers for the encodings and labels of SPEC.md sections 3 to 6,
//! computed by an independent Python implementation:
//! `tests/vectors/cosign-encoding.py`, from the two test-only identities in
//! `tests/vectors/cosign-encoding-inputs.json`.
//!
//! Signatures are randomized, so the vector gives the bytes that each one
//! covers, and this test checks that the implementation's signatures verify
//! over exactly those bytes under the stated context.

use serde_json::Value;
use zunker_cosign::composite::SIGNATURE_LEN;
use zunker_cosign::encryption::OVERHEAD;
use zunker_cosign::frame::{
    seal, Envelope, Frame, Network, CHUNK_LEN, MAX_PAYLOAD, MAX_SEALED, TESTNET_BYTE,
};
use zunker_cosign::identity::Identity;
use zunker_cosign::message::{
    encode_signed_copy, BatchDigest, Evidence, Kind, PolicyAck, ProposalId, Ready, Refuse,
    RefuseReason, Status,
};
use zunker_cosign::session::{PolicyId, SessionId, Terms};
use zunker_cosign::zip48;

fn load(name: &str) -> Value {
    let path = format!("{}/tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn hex(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn h32(v: &Value) -> [u8; 32] {
    hex(v).try_into().unwrap()
}

fn num(v: &Value) -> u64 {
    v.as_u64().unwrap()
}

struct Fixture {
    v: Value,
    alice: Identity,
    bob: Identity,
}

fn fixture() -> Fixture {
    let inputs = load("cosign-encoding-inputs.json");
    let ids: Vec<Identity> = inputs["parties"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            let id = Identity::from_json(&p["identity"].to_string()).unwrap();
            // The stored card is the one the identity makes, field for field.
            let card: Value = serde_json::from_str(&id.card().to_json()).unwrap();
            assert_eq!(card, p["card"]);
            id
        })
        .collect();
    let [alice, bob]: [Identity; 2] = ids.try_into().ok().unwrap();
    Fixture {
        v: load("cosign-encoding.json"),
        alice,
        bob,
    }
}

impl Fixture {
    fn by_name(&self, name: &str) -> &Identity {
        match name {
            "Alice" => &self.alice,
            "Bob" => &self.bob,
            _ => panic!("{name}"),
        }
    }

    fn terms(&self) -> Terms {
        let s = &self.v["session"];
        Terms {
            name: s["name"].as_str().unwrap().into(),
            network: Network::Test,
            required: u8::try_from(num(&s["k"])).unwrap(),
            keys: u32::try_from(num(&s["keys"])).unwrap(),
            roster: vec![self.alice.card().clone(), self.bob.card().clone()],
            coordinator: self.alice.card().fingerprint(),
            code: s["code"].as_str().unwrap().into(),
        }
        .checked()
        .unwrap()
    }

    fn session(&self) -> SessionId {
        SessionId(h32(&self.v["session"]["session"]))
    }
}

#[test]
fn constants() {
    let c = &fixture().v["constants"];
    assert_eq!(num(&c["signature_len"]), SIGNATURE_LEN as u64);
    assert_eq!(num(&c["encryption_overhead"]), OVERHEAD as u64);
    assert_eq!(num(&c["max_sealed"]), MAX_SEALED as u64);
    assert_eq!(num(&c["chunk_len"]), CHUNK_LEN as u64);
    assert_eq!(num(&c["max_payload"]), MAX_PAYLOAD as u64);
    assert_eq!(num(&c["network_byte"]), u64::from(TESTNET_BYTE));
    assert_eq!(Network::Regtest.to_byte(), TESTNET_BYTE);
}

#[test]
fn fingerprints_and_card_statements() {
    let f = fixture();
    for (card, want) in [f.alice.card(), f.bob.card()]
        .into_iter()
        .zip(f.v["cards"].as_array().unwrap())
    {
        assert_eq!(card.name(), want["name"].as_str().unwrap());
        assert_eq!(card.fingerprint().0, h32(&want["fingerprint"]));
        assert_eq!(
            card.fingerprint().grouped(),
            want["fingerprint_grouped"].as_str().unwrap()
        );
        assert_eq!(card.kem_key().hash(), h32(&want["kem_key_hash"]));
        // The card's own signature covers exactly the vector's statement.
        let json: Value = serde_json::from_str(&card.to_json()).unwrap();
        let signature = hex(&json["signature"]);
        let statement = hex(&want["card_statement"]);
        assert!(card
            .key()
            .verify(b"zunker-cosign/v3/card", &statement, &signature));
        assert!(!card
            .key()
            .verify(b"zunker-cosign/v3/frame", &statement, &signature));
    }
}

#[test]
fn session_id_and_roster_order() {
    let f = fixture();
    let terms = f.terms();
    let roster: Vec<[u8; 32]> = f.v["session"]["roster"]
        .as_array()
        .unwrap()
        .iter()
        .map(h32)
        .collect();
    let ours: Vec<[u8; 32]> = terms.fingerprints().iter().map(|fp| fp.0).collect();
    assert_eq!(ours, roster);
    assert_eq!(terms.id(), f.session());
}

#[test]
fn a_single_frame_is_byte_for_byte_the_vector() {
    let f = fixture();
    let v = &f.v["frames"]["key_batch"];
    let from = f.by_name(v["sender"].as_str().unwrap());
    let to = f.by_name(v["recipient"].as_str().unwrap());
    let envelope = Envelope {
        kind: Kind::KeyBatch,
        network: Network::Test,
        session: f.session(),
        policy: PolicyId(h32(&v["policy"])),
        recipient: to.card().fingerprint(),
        seq: num(&v["seq"]),
        created: num(&v["created"]),
    };
    let frames = seal(from, &envelope, &hex(&v["payload"])).unwrap();
    assert_eq!(frames.len(), 1);
    let signed = hex(&v["signed"]);
    let (ours, signature) = frames[0].split_at(frames[0].len() - SIGNATURE_LEN);
    assert_eq!(ours, &signed[..]);
    assert!(from
        .card()
        .key()
        .verify(b"zunker-cosign/v3/frame", &signed, signature));
    let parsed = Frame::parse(&frames[0]).unwrap();
    assert!(parsed.verify(from.card()));
    assert_eq!(parsed.header.kind.to_byte(), 1);
}

#[test]
fn a_message_of_two_chunks_has_the_vector_headers() {
    let f = fixture();
    let v = &f.v["frames"]["two_chunks"];
    let payload: Vec<u8> = (0..CHUNK_LEN + 1)
        .map(|i| u8::try_from((i * 7 + 3) % 256).unwrap())
        .collect();
    let envelope = Envelope {
        kind: Kind::PcztProposal,
        network: Network::Test,
        session: f.session(),
        policy: PolicyId(h32(&v["policy"])),
        recipient: f.bob.card().fingerprint(),
        seq: num(&v["seq"]),
        created: num(&v["created"]),
    };
    let frames = seal(&f.alice, &envelope, &payload).unwrap();
    let headers = v["headers"].as_array().unwrap();
    let chunk_lens = v["chunk_lens"].as_array().unwrap();
    assert_eq!(frames.len(), headers.len());
    for ((frame, header), len) in frames.iter().zip(headers).zip(chunk_lens) {
        assert_eq!(frame[..191], hex(header)[..]);
        assert_eq!(frame.len() as u64, 191 + num(len) + SIGNATURE_LEN as u64);
        let parsed = Frame::parse(frame).unwrap();
        assert_eq!(parsed.header.payload_hash, h32(&v["payload_hash"]));
        assert!(parsed.verify(f.alice.card()));
    }
}

#[test]
fn chunk_splits() {
    let f = fixture();
    for split in f.v["frames"]["splits"].as_array().unwrap() {
        let total = usize::try_from(num(&split["total"])).unwrap();
        let count = total.div_ceil(CHUNK_LEN);
        assert_eq!(count as u64, num(&split["count"]));
        assert_eq!(
            (total - (count - 1) * CHUNK_LEN) as u64,
            num(&split["last_chunk"])
        );
    }
}

#[test]
fn message_hashes_and_encodings() {
    let f = fixture();
    let m = &f.v["messages"];
    let session = f.session();
    let terms = f.terms();
    let n = terms.roster.len();

    // Digests, in roster order.
    let digests: Vec<BatchDigest> = terms
        .roster
        .iter()
        .map(|c| BatchDigest::of(&hex(&m["batches"][c.name()])))
        .collect();
    let want: Vec<[u8; 32]> = m["batch_digests"]
        .as_array()
        .unwrap()
        .iter()
        .map(h32)
        .collect();
    assert_eq!(digests.iter().map(|d| d.0).collect::<Vec<_>>(), want);
    // devtool's ZPQM policy, re-encoded as ZIP 48's Z48P and hashed as ZIP 48 says.
    let zpqm = hex(&m["policy"]);
    assert_eq!(zip48::z48p_of_zpqm(&zpqm).unwrap(), hex(&m["policy_z48p"]));
    let policy = PolicyId::of(&zpqm).unwrap();
    assert_eq!(policy.0, h32(&m["policy_hash"]));
    assert_eq!(PolicyId::of(&hex(&m["policy_z48p"])), Some(policy));

    // PolicyAck: layout, context and signed statement.
    let ack = PolicyAck::sign(&f.alice, session, policy, digests.clone()).unwrap();
    let encoded = ack.encode();
    assert_eq!(encoded.len() as u64, num(&m["ack_len"]));
    let prefix = hex(&m["ack_unsigned_prefix"]);
    assert_eq!(encoded[..prefix.len()], prefix[..]);
    assert!(f.alice.card().key().verify(
        m["ack_context"].as_str().unwrap().as_bytes(),
        &hex(&m["ack_statement"]),
        &encoded[prefix.len()..],
    ));
    assert_eq!(PolicyAck::decode(&encoded, n).unwrap(), ack);

    // Ready: transcript, context, signed message and layout.
    let acks: Vec<PolicyAck> = terms
        .roster
        .iter()
        .map(|c| {
            let who = if c.fingerprint() == f.alice.card().fingerprint() {
                &f.alice
            } else {
                &f.bob
            };
            PolicyAck::sign(who, session, policy, digests.clone()).unwrap()
        })
        .collect();
    let roster = terms.fingerprints();
    assert_eq!(
        Ready::transcript(session, &roster, policy, &acks),
        h32(&m["transcript"])
    );
    let ready = Ready::sign(&f.bob, session, &roster, policy, acks).unwrap();
    let encoded = ready.encode();
    assert_eq!(encoded.len() as u64, num(&m["ready_len"]));
    assert_eq!(encoded[..32], policy.0);
    assert!(f.bob.card().key().verify(
        m["ready_context"].as_str().unwrap().as_bytes(),
        &hex(&m["ready_message"]),
        &encoded[encoded.len() - SIGNATURE_LEN..],
    ));
    assert!(ready.verify(f.bob.card(), session, &terms.roster));

    // Status, SignedCopy.
    let pczt = hex(&m["pczt"]);
    let proposal = ProposalId::of(&pczt);
    assert_eq!(proposal.0, h32(&m["proposal_id"]));
    assert_eq!(
        Status::broadcast(proposal, hex(&m["txid"])).encode(),
        hex(&m["status"])
    );
    assert_eq!(encode_signed_copy(proposal, &pczt), hex(&m["signed_copy"]));

    // Refuse.
    let plain = Refuse {
        reason: RefuseReason::PolicyMismatch,
        accused: None,
        evidence: vec![],
    };
    assert_eq!(plain.encode(), hex(&m["refuse_policy_mismatch"]));
    let bob = f.bob.card().fingerprint();
    let dummy = PolicyAck::decode(&hex(&m["refuse_ack_mismatch_evidence_ack"]), n).unwrap();
    let accusing = Refuse {
        reason: RefuseReason::AckMismatch,
        accused: Some(bob),
        evidence: vec![Evidence::Ack(bob, dummy)],
    };
    let bytes = hex(&m["refuse_ack_mismatch"]);
    assert_eq!(accusing.encode(), bytes);
    assert_eq!(Refuse::decode(&bytes, n).unwrap(), accusing);
}

#[test]
fn labels_are_listed_once() {
    let f = fixture();
    let labels = f.v["labels"].as_array().unwrap();
    let mut seen = std::collections::BTreeSet::new();
    for l in labels {
        let bytes = hex(&l["hex"]);
        assert_eq!(bytes, l["ascii"].as_str().unwrap().as_bytes());
        assert!(seen.insert(bytes), "{l}");
    }
}
