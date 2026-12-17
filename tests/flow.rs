//! The protocol between cosigners, honest and not. devtool is replaced by a
//! small model of its setup commands; `tests/e2e_regtest.py` runs the real one.

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;

use anyhow::{bail, Result};
use tempfile::TempDir;
use zunker_client::{LoopbackTransport, OnionAddr, ServerEntry, ServerList};
use zunker_cosign::channel::{Channel, PostChannel};
use zunker_cosign::driver::Wallet;
use zunker_cosign::frame::{seal, Envelope, Frame, Network, CHUNK_LEN};
use zunker_cosign::identity::{Fingerprint, Identity};
use zunker_cosign::message::{encode_signed_copy, BatchDigest, Kind, PolicyAck, ProposalId};
use zunker_cosign::multisig::{Checked, DevtoolConfig, Multisig};
use zunker_cosign::session::{NotUsable, Phase, PolicyId, Reject, Session, Terms, TermsError};
use zunker_cosign::store::Home;
use zunker_server::{Config, CoreVerifier, Server, SqliteStore, SystemClock};

const NAMES: [&str; 3] = ["Alice", "Bob", "Carol"];

// ---- A model of devtool ---------------------------------------------------

/// Batches are a header, the name and random bytes; a policy lists them.
struct Model {
    own: RefCell<Vec<u8>>,
    accepted: RefCell<Vec<PolicyId>>,
}

fn model_batch(name: &str) -> Vec<u8> {
    let mut keys = [0u8; 80];
    getrandom::fill(&mut keys).unwrap();
    [b"ZPQM\x01\x01\x02", name.as_bytes(), &keys].concat()
}

fn model_policy(required: u8, batches: &[Vec<u8>]) -> Vec<u8> {
    let mut out = b"ZPQM\x01\x03\x02".to_vec();
    out.extend([required, batches.len() as u8]);
    for b in batches {
        out.push(b.len() as u8);
        out.extend(b);
    }
    out
}

impl Multisig for Model {
    fn key_batch(&self, name: &str, _keys: u32, out: &Path) -> Result<()> {
        let batch = model_batch(name);
        std::fs::write(out, &batch)?;
        *self.own.borrow_mut() = batch;
        Ok(())
    }

    fn create(&self, _: &str, required: u8, batches: &[PathBuf], out: &Path) -> Result<()> {
        let batches: Vec<_> = batches.iter().map(|b| std::fs::read(b).unwrap()).collect();
        std::fs::write(out, model_policy(required, &batches))?;
        Ok(())
    }

    fn check(&self, policy: &Path) -> Result<Checked> {
        let bytes = std::fs::read(policy)?;
        let own = self.own.borrow();
        if !bytes.windows(own.len()).any(|w| w == &own[..]) {
            bail!("own keys differ");
        }
        Ok(Checked {
            id: PolicyId::of(&bytes),
            required: bytes[7].into(),
            cosigners: bytes[8].into(),
        })
    }

    fn accept(&self, p: &Path, id: PolicyId, t: (u8, usize), confirmed: &[&str]) -> Result<()> {
        assert_eq!(PolicyId::of(&std::fs::read(p)?), id);
        assert_eq!(confirmed.len(), t.1 - 1);
        self.accepted.borrow_mut().push(id);
        Ok(())
    }
}

// ---- Mailboxes in memory --------------------------------------------------

#[derive(Clone, Default)]
struct Net(Rc<RefCell<HashMap<String, Vec<Vec<u8>>>>>);

struct MemChannel {
    net: Net,
    me: String,
}

impl Channel for MemChannel {
    async fn send(&mut self, to: &str, frame: &[u8]) -> Result<()> {
        let mut net = self.net.0.borrow_mut();
        net.entry(to.to_owned()).or_default().push(frame.to_vec());
        Ok(())
    }

    async fn receive(&mut self) -> Result<Vec<Vec<u8>>> {
        Ok(self.net.0.borrow_mut().remove(&self.me).unwrap_or_default())
    }
}

// ---- Cosigners ------------------------------------------------------------

struct Party {
    wallet: Wallet<'static>,
    model: Model,
    _dir: TempDir,
}

impl Party {
    fn me(&self) -> Fingerprint {
        self.wallet.session.me
    }

    async fn round(&mut self, net: &Net) {
        let mut channel = MemChannel {
            net: net.clone(),
            me: self.wallet.identity.card().mailbox().to_owned(),
        };
        self.wallet.round(&mut channel, &self.model).await.unwrap();
    }

    fn rejected(&self, what: &str) -> bool {
        self.wallet
            .session
            .rejections()
            .iter()
            .any(|r| r.contains(what))
    }

    fn phase(&self) -> Phase {
        self.wallet.session.phase()
    }
}

fn terms(ids: &[&'static Identity], name: &str, code: &str) -> Terms {
    Terms {
        name: name.into(),
        network: Network::Regtest,
        required: 2,
        keys: 1,
        roster: ids.iter().map(|i| i.card().clone()).collect(),
        coordinator: ids[0].card().fingerprint(),
        code: code.into(),
    }
}

fn identity(name: &str) -> &'static Identity {
    Box::leak(Box::new(Identity::generate(name).unwrap()))
}

fn parties() -> Vec<Party> {
    let ids: Vec<_> = NAMES.iter().map(|n| identity(n)).collect();
    ids.iter()
        .map(|id| {
            let dir = TempDir::new().unwrap();
            let home: &'static Home = Box::leak(Box::new(Home::open(dir.path()).unwrap()));
            let terms = terms(&ids, "Treasury", &"ab".repeat(16));
            let me = id.card().fingerprint();
            let session = Session::new(terms, me, DevtoolConfig::default()).unwrap();
            home.create_session(&session).unwrap();
            Party {
                wallet: Wallet {
                    home,
                    identity: id,
                    session,
                },
                model: Model {
                    own: RefCell::default(),
                    accepted: RefCell::default(),
                },
                _dir: dir,
            }
        })
        .collect()
}

async fn ready() -> (Net, Vec<Party>) {
    let (net, mut p) = (Net::default(), parties());
    for _ in 0..5 {
        for party in &mut p {
            party.round(&net).await;
        }
    }
    assert!(p.iter().all(|p| p.phase() == Phase::Active));
    (net, p)
}

/// The frames of one message from `from` to `to`, outside `from`'s session state.
fn forge(
    from: &Identity,
    s: &Session,
    to: Fingerprint,
    kind: Kind,
    seq: u64,
    body: &[u8],
) -> Vec<Vec<u8>> {
    let policy = match kind {
        Kind::KeyBatch => PolicyId::NONE,
        _ => s.policy_id().unwrap_or(PolicyId::NONE),
    };
    let envelope = Envelope {
        kind,
        network: s.terms.network,
        session: s.terms.id(),
        policy,
        recipient: to,
        seq,
        created: 0,
    };
    seal(from, &envelope, body).unwrap()
}

// ---- Honest cosigners -----------------------------------------------------

#[tokio::test]
async fn three_cosigners_set_up_over_a_post_server() {
    let server_id = [0x42u8; 32];
    let config = Config::from_toml(&format!(
        "listen = \"127.0.0.1:0\"\nserver_id = \"{}\"\ndatabase = \":memory:\"\n",
        hex::encode(server_id)
    ))
    .unwrap();
    let server = Arc::new(Server::new(
        config,
        Arc::new(SqliteStore::open_in_memory().unwrap()),
        Arc::new(CoreVerifier),
        Arc::new(SystemClock),
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(server.serve(listener));
    let onion: OnionAddr = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion:7878"
        .parse()
        .unwrap();

    let mut p = parties();
    let mut channels: Vec<PostChannel> = p
        .iter()
        .map(|party| {
            let servers = ServerList::new(vec![ServerEntry {
                server_id,
                onion: onion.clone(),
            }]);
            let transport = LoopbackTransport::new(HashMap::from([(onion.clone(), addr)]));
            PostChannel::new(
                transport.unwrap(),
                servers.unwrap(),
                party.wallet.identity,
                party._dir.path(),
            )
            .unwrap()
        })
        .collect();
    for _ in 0..5 {
        for (party, channel) in p.iter_mut().zip(&mut channels) {
            party.wallet.round(channel, &party.model).await.unwrap();
        }
    }
    let ids: Vec<_> = p
        .iter()
        .map(|p| p.wallet.session.usable_policy().unwrap().1)
        .collect();
    assert!(ids.iter().all(|id| *id == ids[0]));
    for party in &p {
        assert_eq!(*party.model.accepted.borrow(), [ids[0]]);
        assert_eq!(party.wallet.session.rejections(), [] as [String; 0]);
        assert_eq!(party.wallet.session.missing(), []);
    }

    // A message of three Envelopes.
    let pczt = vec![7u8; 2 * CHUNK_LEN + 1];
    let id = p[1]
        .wallet
        .session
        .add_own_proposal(1, pczt.clone())
        .unwrap();
    let bob = p[1].wallet.identity;
    p[1].wallet
        .session
        .broadcast(bob, Kind::PcztProposal, 1, &pczt)
        .unwrap();
    for i in [1, 0, 2] {
        let party = &mut p[i];
        party
            .wallet
            .round(&mut channels[i], &party.model)
            .await
            .unwrap();
    }
    for i in [0, 2] {
        assert_eq!(p[i].wallet.session.proposal(id).unwrap().pczt.0, pczt);
    }
}

#[tokio::test]
async fn no_policy_is_usable_before_every_acknowledgement() {
    let (net, mut p) = (Net::default(), parties());
    for party in &mut p {
        party.round(&net).await;
    }
    // Everyone's batch is out. Alice makes the policy; Bob acknowledges; Carol is silent.
    for i in [0, 1, 0, 1, 0, 1] {
        p[i].round(&net).await;
    }
    for i in [0, 1] {
        let s = &mut p[i].wallet.session;
        assert_eq!(s.phase(), Phase::Acks);
        assert_eq!(
            s.usable_policy().unwrap_err(),
            NotUsable::MissingAcks(vec!["Carol".into()])
        );
        assert!(s.add_own_proposal(0, vec![1]).is_err());
        assert!(s.add_own_copy(ProposalId([0; 32]), vec![1]).is_err());
        assert!(p[i].wallet.usable_policy_file().is_err());
        assert!(p[i].model.accepted.borrow().is_empty());
    }
    for i in [2, 0, 1, 2] {
        p[i].round(&net).await;
    }
    assert!(p.iter().all(|p| p.phase() == Phase::Active));
}

#[tokio::test]
async fn a_saved_session_continues() {
    let (_, p) = ready().await;
    let w = &p[1].wallet;
    w.save().unwrap();
    let again = w.home.load("Treasury").unwrap();
    assert_eq!(
        again.usable_policy().unwrap(),
        w.session.usable_policy().unwrap()
    );
}

// ---- A dishonest coordinator ------------------------------------------------

/// Runs the setup until Alice, the coordinator, holds every batch, without
/// letting her send a policy.
async fn batches_exchanged() -> (Net, Vec<Party>) {
    let (net, mut p) = (Net::default(), parties());
    for i in [1, 2, 0] {
        p[i].round(&net).await;
    }
    // Alice received both batches in her round and proposed; drop those proposals
    // and her acknowledgements, and leave only her batch.
    for mailbox in net.0.borrow_mut().values_mut() {
        mailbox.retain(|f| Frame::parse(f).unwrap().header.kind == Kind::KeyBatch);
    }
    (net, p)
}

fn propose_to(p: &[Party], net: &Net, to: usize, policy: &[u8]) {
    let alice = &p[0].wallet;
    let envelope = Envelope {
        kind: Kind::PolicyProposal,
        network: Network::Regtest,
        session: alice.session.terms.id(),
        policy: PolicyId::of(policy),
        recipient: p[to].me(),
        seq: 2,
        created: 0,
    };
    let frames = seal(alice.identity, &envelope, policy).unwrap();
    let mailbox = p[to].wallet.identity.card().mailbox().to_owned();
    net.0
        .borrow_mut()
        .entry(mailbox)
        .or_default()
        .extend(frames);
}

fn roster_batches(s: &Session) -> Vec<(Fingerprint, Vec<u8>)> {
    let all = s.all_batches().unwrap();
    all.into_iter().map(|(f, b)| (f, b.to_vec())).collect()
}

#[tokio::test]
async fn a_replaced_key_batch_is_refused_by_everyone() {
    let (net, mut p) = batches_exchanged().await;
    let bob = p[1].me();
    let batches: Vec<_> = roster_batches(&p[0].wallet.session)
        .into_iter()
        .map(|(f, b)| if f == bob { model_batch("Bob") } else { b })
        .collect();
    let evil = model_policy(2, &batches);
    for i in [1, 2] {
        propose_to(&p, &net, i, &evil);
        p[i].round(&net).await;
        assert_eq!(p[i].phase(), Phase::Refused);
        assert!(!p[i].wallet.session.has_acknowledged());
        assert!(matches!(
            p[i].wallet.session.usable_policy(),
            Err(NotUsable::Refused(_))
        ));
    }
    // The refusal reaches the others, and is final.
    p[0].round(&net).await;
    assert_eq!(p[0].wallet.session.peer_refusals().len(), 2);
    p[1].round(&net).await;
    assert_eq!(p[1].phase(), Phase::Refused);
}

#[tokio::test]
async fn a_lower_threshold_is_refused() {
    let (net, mut p) = batches_exchanged().await;
    let batches: Vec<_> = roster_batches(&p[0].wallet.session)
        .into_iter()
        .map(|(_, b)| b)
        .collect();
    propose_to(&p, &net, 1, &model_policy(1, &batches));
    p[1].round(&net).await;
    assert_eq!(p[1].phase(), Phase::Refused);
}

/// The coordinator gives Bob and Carol different batches *of its own*, and to
/// each the policy that fits. Each policy is right by itself; only the
/// acknowledgements show the difference.
#[tokio::test]
async fn a_policy_that_differs_between_cosigners_is_refused() {
    let (net, mut p) = (Net::default(), parties());
    p[1].round(&net).await;
    p[2].round(&net).await;
    let alice = p[0].wallet.identity;
    let session = p[0].wallet.session.clone();
    let others: HashMap<_, _> = [1, 2]
        .map(|i| (p[i].me(), p[i].model.own.borrow().clone()))
        .into();
    for i in [1, 2] {
        let own = model_batch("Alice");
        let batches: Vec<_> = session
            .terms
            .roster
            .iter()
            .map(|c| others.get(&c.fingerprint()).unwrap_or(&own).clone())
            .collect();
        let mailbox = p[i].wallet.identity.card().mailbox().to_owned();
        let frames = forge(alice, &session, p[i].me(), Kind::KeyBatch, 1, &own);
        net.0
            .borrow_mut()
            .entry(mailbox)
            .or_default()
            .extend(frames);
        propose_to(&p, &net, i, &model_policy(2, &batches));
    }
    // Neither hears from the other before it acknowledged.
    let sent: Vec<Net> = [1, 2]
        .map(|i| {
            let mailbox = p[i].wallet.identity.card().mailbox().to_owned();
            let mail = net.0.borrow_mut().remove(&mailbox).unwrap();
            Net(Rc::new(RefCell::new(HashMap::from([(mailbox, mail)]))))
        })
        .into();
    for (i, own) in [1, 2].into_iter().zip(&sent) {
        p[i].round(own).await;
        // So far everything looks right, but nothing is usable.
        assert!(p[i].wallet.session.has_acknowledged());
        assert_eq!(p[i].phase(), Phase::Acks);
    }
    for own in sent {
        for (mailbox, mail) in own.0.take() {
            net.0.borrow_mut().entry(mailbox).or_default().extend(mail);
        }
    }
    for i in [1, 2] {
        p[i].round(&net).await;
        assert_eq!(p[i].phase(), Phase::Refused);
        let why = p[i].wallet.session.refused().unwrap();
        assert!(why.contains("acknowledged a different policy"), "{why}");
        assert!(p[i].model.accepted.borrow().is_empty());
    }
}

#[tokio::test]
async fn only_the_coordinator_proposes_a_policy() {
    let (_, mut p) = batches_exchanged().await;
    let policy = model_policy(2, &[]);
    let (bob, s, carol) = (p[1].wallet.identity, p[1].wallet.session.clone(), p[2].me());
    let envelope = Envelope {
        kind: Kind::PolicyProposal,
        network: Network::Regtest,
        session: s.terms.id(),
        policy: PolicyId::of(&policy),
        recipient: carol,
        seq: 9,
        created: 0,
    };
    let frames = seal(bob, &envelope, &policy).unwrap();
    let got = p[2].wallet.session.ingest(&frames[0]);
    assert_eq!(got, Err(Reject::NotCoordinator("Bob".into())));
}

// ---- Forged, changed, replayed and misdirected messages -------------------

#[tokio::test]
async fn a_changed_byte_anywhere_is_rejected() {
    let (_, mut p) = ready().await;
    let (bob, s, alice) = (p[1].wallet.identity, p[1].wallet.session.clone(), p[0].me());
    let frame = forge(bob, &s, alice, Kind::PcztProposal, 50, b"pczt").remove(0);
    for i in (0..240)
        .chain((240..frame.len()).step_by(97))
        .chain([frame.len() - 1])
    {
        let mut bad = frame.clone();
        bad[i] ^= 1;
        assert!(p[0].wallet.session.ingest(&bad).is_err(), "byte {i}");
    }
    for bad in [
        &frame[1..],
        &frame[..frame.len() - 1],
        &[],
        &[frame.clone(), vec![0]].concat(),
    ] {
        assert!(p[0].wallet.session.ingest(bad).is_err());
    }
    assert!(p[0].wallet.session.proposals().is_empty());
    // The rejected copies did not use up the sequence number.
    assert_eq!(
        p[0].wallet.session.ingest(&frame),
        Ok(Some(Kind::PcztProposal))
    );
}

#[tokio::test]
async fn a_changed_key_batch_is_rejected_and_the_real_one_still_works() {
    let p = parties();
    let (bob, s) = (p[1].wallet.identity, p[1].wallet.session.clone());
    let mut alice = p[0].wallet.session.clone();
    let batch = model_batch("Bob");
    let real = forge(bob, &s, p[0].me(), Kind::KeyBatch, 1, &batch).remove(0);
    let mut changed = real.clone();
    let key = real.windows(batch.len()).position(|w| w == batch).unwrap() + 40;
    changed[key] ^= 1;
    assert_eq!(
        alice.ingest(&changed),
        Err(Reject::BadSignature("Bob".into()))
    );
    assert_eq!(alice.received(&p[1].me()), (false, false));
    assert_eq!(alice.ingest(&real), Ok(Some(Kind::KeyBatch)));
}

#[tokio::test]
async fn replays_are_rejected() {
    let (net, mut p) = ready().await;
    let (bob, s) = (p[1].wallet.identity, p[1].wallet.session.clone());
    let (alice, carol) = (p[0].me(), p[2].me());
    let frame = forge(bob, &s, alice, Kind::PcztProposal, 50, b"pczt").remove(0);
    p[0].wallet.session.ingest(&frame).unwrap();
    // To the same cosigner again.
    assert_eq!(
        p[0].wallet.session.ingest(&frame),
        Err(Reject::Replay("Bob".into(), 50))
    );
    assert_eq!(p[0].wallet.session.proposals().len(), 1);
    // To another cosigner.
    assert_eq!(p[2].wallet.session.ingest(&frame), Err(Reject::NotForMe));
    // Another message with the same number.
    let other = forge(bob, &s, alice, Kind::PcztProposal, 50, b"other").remove(0);
    assert_eq!(
        p[0].wallet.session.ingest(&other),
        Err(Reject::ReusedSeq("Bob".into(), 50))
    );
    // Into another setup with the same people and the same terms.
    let mut t = s.terms.clone();
    t.code = "cd".repeat(16);
    let mut again = Session::new(t, alice, DevtoolConfig::default()).unwrap();
    assert_eq!(again.ingest(&frame), Err(Reject::OtherSession));
    // Everything that was ever sent, once more.
    for party in &mut p {
        let outbox = &mut party.wallet.session.outbox;
        outbox.iter_mut().for_each(|o| o.delivered = false);
        party.round(&net).await;
    }
    for party in &mut p {
        party.round(&net).await;
        assert!(party.rejected("replayed message"));
        assert_eq!(party.phase(), Phase::Active);
    }
    assert_eq!(
        p[2].wallet
            .session
            .copy_of(ProposalId::of(b"pczt"), &carol)
            .map(|c| c.from),
        None
    );
}

#[tokio::test]
async fn non_members_are_rejected() {
    let (_, mut p) = ready().await;
    let mallory = identity("Mallory");
    let (alice, bob) = (p[0].me(), p[1].me());
    let s = p[1].wallet.session.clone();
    let copy = encode_signed_copy(ProposalId::of(b"pczt"), b"signed");
    let frame = forge(mallory, &s, alice, Kind::SignedCopy, 1, &copy).remove(0);
    let got = p[0].wallet.session.ingest(&frame);
    assert_eq!(
        got,
        Err(Reject::NotAMember(mallory.card().fingerprint().short()))
    );
    // Mallory's signature under Bob's fingerprint: the sender field follows the
    // 7 fixed bytes, the session and the policy.
    let mut posing = frame;
    posing[7 + 64..7 + 96].copy_from_slice(&bob.0);
    let got = p[0].wallet.session.ingest(&posing);
    assert_eq!(got, Err(Reject::BadSignature("Bob".into())));
    assert_eq!(
        p[0].wallet.session.copies(ProposalId::of(b"pczt")).count(),
        0
    );
    // A cosigner's own messages do not come from the mailbox.
    let own = forge(p[0].wallet.identity, &s, bob, Kind::SignedCopy, 1, &copy).remove(0);
    assert!(matches!(
        p[0].wallet.session.ingest(&own),
        Err(Reject::NotAMember(_))
    ));
}

#[tokio::test]
async fn messages_bound_to_another_policy_are_rejected() {
    let (_, mut p) = ready().await;
    let (bob, s, alice) = (p[1].wallet.identity, p[1].wallet.session.clone(), p[0].me());
    let mut envelope = Envelope {
        kind: Kind::PcztProposal,
        network: Network::Regtest,
        session: s.terms.id(),
        policy: PolicyId([9; 32]),
        recipient: alice,
        seq: 60,
        created: 0,
    };
    let frame = seal(bob, &envelope, b"pczt").unwrap().remove(0);
    assert_eq!(
        p[0].wallet.session.ingest(&frame),
        Err(Reject::OtherPolicy("Bob".into()))
    );
    // Without any policy.
    envelope.policy = PolicyId::NONE;
    envelope.seq = 61;
    let frame = seal(bob, &envelope, b"pczt").unwrap().remove(0);
    assert!(matches!(
        p[0].wallet.session.ingest(&frame),
        Err(Reject::BadBody(..))
    ));
    // Testnet, not regtest.
    envelope.network = Network::Test;
    let frame = seal(bob, &envelope, b"pczt").unwrap().remove(0);
    assert_eq!(
        p[0].wallet.session.ingest(&frame),
        Err(Reject::OtherNetwork)
    );
}

#[tokio::test]
async fn chunks_arrive_in_any_order_but_only_whole_messages_count() {
    let (_, mut p) = ready().await;
    let (bob, s, alice) = (p[1].wallet.identity, p[1].wallet.session.clone(), p[0].me());
    let pczt: Vec<u8> = (0..CHUNK_LEN * 2 + 5).map(|i| i as u8).collect();
    let frames = forge(bob, &s, alice, Kind::PcztProposal, 5, &pczt);
    assert_eq!(frames.len(), 3);
    let a = &mut p[0].wallet.session;
    assert_eq!(a.ingest(&frames[2]), Ok(None));
    assert_eq!(a.ingest(&frames[2]), Err(Reject::Replay("Bob".into(), 5)));
    assert_eq!(a.ingest(&frames[0]), Ok(None));
    // A chunk of another message under the same number does not mix in.
    let other = forge(bob, &s, alice, Kind::PcztProposal, 5, &vec![1; pczt.len()]);
    assert_eq!(a.ingest(&other[1]), Err(Reject::ReusedSeq("Bob".into(), 5)));
    assert!(a.proposals().is_empty());
    assert!(a
        .missing()
        .iter()
        .any(|(who, seqs)| who == "Bob" && seqs.contains(&5)));
    assert_eq!(a.ingest(&frames[1]), Ok(Some(Kind::PcztProposal)));
    assert_eq!(a.proposals()[0].pczt.0, pczt);
}

#[tokio::test]
async fn an_acknowledgement_counts_only_for_its_signer_and_content() {
    let (_, mut p) = ready().await;
    let s = p[1].wallet.session.clone();
    let digests: Vec<_> = roster_batches(&s)
        .iter()
        .map(|(_, b)| BatchDigest::of(b))
        .collect();
    let id = s.policy_id().unwrap();
    // Bob passes on Carol's valid acknowledgement as his own.
    let carols = PolicyAck::sign(p[2].wallet.identity, s.terms.id(), id, digests.clone()).unwrap();
    let frame = forge(
        p[1].wallet.identity,
        &s,
        p[0].me(),
        Kind::PolicyAck,
        50,
        &carols.encode(),
    );
    let got = p[0].wallet.session.ingest(&frame[0]);
    assert_eq!(got, Err(Reject::BadBody("Bob".into(), Kind::PolicyAck)));
    // Bob takes his acknowledgement back for another one.
    let mut changed = digests;
    changed.reverse();
    let (bob, alice) = (p[1].wallet.identity, p[0].me());
    let second = PolicyAck::sign(bob, s.terms.id(), id, changed).unwrap();
    let frame = forge(bob, &s, alice, Kind::PolicyAck, 51, &second.encode());
    let conflict = Err(Reject::Conflict("Bob".into(), Kind::PolicyAck));
    // In a finished wallet that changes nothing: one cosigner cannot block it.
    assert_eq!(p[0].wallet.session.ingest(&frame[0]), conflict);
    assert_eq!(p[0].phase(), Phase::Active);
}

#[tokio::test]
async fn a_second_key_batch_during_the_setup_ends_it() {
    let p = parties();
    let (bob, s) = (p[1].wallet.identity, p[1].wallet.session.clone());
    let mut alice = p[0].wallet.session.clone();
    let batch = |seq| forge(bob, &s, p[0].me(), Kind::KeyBatch, seq, &model_batch("Bob")).remove(0);
    assert_eq!(alice.ingest(&batch(1)), Ok(Some(Kind::KeyBatch)));
    let conflict = Err(Reject::Conflict("Bob".into(), Kind::KeyBatch));
    assert_eq!(alice.ingest(&batch(2)), conflict);
    assert_eq!(alice.phase(), Phase::Refused);
    assert_eq!(alice.ingest(&batch(3)), Err(Reject::SetupRefused));
}

#[test]
fn different_terms_give_different_sessions() {
    let ids: Vec<_> = NAMES.iter().map(|n| identity(n)).collect();
    let base = || terms(&ids, "Treasury", &"ab".repeat(16));
    let id = base().checked().unwrap().id();
    let mut reversed = base();
    reversed.roster.reverse();
    assert_eq!(reversed.checked().unwrap().id(), id);
    let changes: [fn(&mut Terms); 6] = [
        |t| t.name = "Treasurz".into(),
        |t| t.required = 3,
        |t| t.keys = 2,
        |t| t.network = Network::Test,
        |t| t.code = "ac".repeat(16),
        |t| t.coordinator = t.roster[1].fingerprint(),
    ];
    for change in changes {
        let mut t = base();
        change(&mut t);
        assert_ne!(t.checked().unwrap().id(), id);
    }
    let mut twice = base();
    twice.roster[1] = twice.roster[0].clone();
    assert_eq!(twice.checked().unwrap_err(), TermsError::Repeated);
}
