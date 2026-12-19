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
use zunker_cosign::encryption::{decrypt, encrypt};
use zunker_cosign::frame::{seal, Envelope, Frame, Network, CHUNK_LEN};
use zunker_cosign::identity::{Fingerprint, Identity};
use zunker_cosign::message::{
    encode_signed_copy, BatchDigest, Evidence, Kind, PolicyAck, ProposalId, Ready, Refuse,
    RefuseReason, Status,
};
use zunker_cosign::multisig::{Checked, DevtoolConfig, DevtoolId, Multisig};
use zunker_cosign::session::{
    NotUsable, Phase, PolicyId, Reject, Session, SessionId, Terms, TermsError, MAX_PARTIAL,
    MAX_PCZT, MAX_SENDER_BYTES, MAX_STORED_BYTES,
};
use zunker_cosign::store::{Home, MAX_HELD_PER_SENDER, MAX_SESSION_JSON};
use zunker_server::{Config, CoreVerifier, Server, SqliteStore, SystemClock};

const NAMES: [&str; 3] = ["Alice", "Bob", "Carol"];

// ---- A model of devtool ---------------------------------------------------

/// Batches and policies in devtool's `ZPQM` encoding (regtest), with random
/// keys, so that the protocol's ZIP 48 policy hash applies to them.
struct Model {
    own: RefCell<Vec<u8>>,
    accepted: RefCell<Vec<DevtoolId>>,
}

fn model_batch(name: &str) -> Vec<u8> {
    let mut seed = [0u8; 32];
    let mut keys = [0u8; 80];
    getrandom::fill(&mut seed).unwrap();
    getrandom::fill(&mut keys).unwrap();
    [
        &b"ZPQM\x01\x02\x02"[..],
        &[name.len() as u8],
        name.as_bytes(),
        &seed,
        &0u32.to_le_bytes(),
        &133_273u32.to_le_bytes(),
        &[0],
        &0u32.to_le_bytes(),
        &[2],
        &keys,
    ]
    .concat()
}

/// A devtool policy of `batches`: each cosigner is its batch without the
/// header and the start index.
fn model_policy(name: &str, required: u8, batches: &[Vec<u8>]) -> Vec<u8> {
    let mut out = b"ZPQM\x01\x03\x02".to_vec();
    out.push(name.len() as u8);
    out.extend(name.as_bytes());
    out.extend([required, batches.len() as u8]);
    for b in batches {
        let rest = &b[7..];
        let id_end = 1 + usize::from(rest[0]) + 32 + 4 + 4 + 1;
        out.extend(&rest[..id_end]);
        out.extend(&rest[id_end + 4..]);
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

    fn create(&self, name: &str, required: u8, batches: &[PathBuf], out: &Path) -> Result<()> {
        let batches: Vec<_> = batches.iter().map(|b| std::fs::read(b).unwrap()).collect();
        std::fs::write(out, model_policy(name, required, &batches))?;
        Ok(())
    }

    fn check(&self, policy: &Path) -> Result<Checked> {
        let bytes = std::fs::read(policy)?;
        let own = self.own.borrow();
        let keys = &own[own.len() - 80..];
        if !bytes.windows(keys.len()).any(|w| w == keys) {
            bail!("own keys differ");
        }
        let at = 8 + usize::from(bytes[7]);
        Ok(Checked {
            id: DevtoolId::of(&bytes),
            required: bytes[at].into(),
            cosigners: bytes[at + 1].into(),
        })
    }

    fn accept(&self, p: &Path, id: DevtoolId, t: (u8, usize), confirmed: &[&str]) -> Result<()> {
        assert_eq!(DevtoolId::of(&std::fs::read(p)?), id);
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
    terms_k(ids, name, code, 2)
}

fn terms_k(ids: &[&'static Identity], name: &str, code: &str, required: u8) -> Terms {
    Terms {
        name: name.into(),
        network: Network::Regtest,
        required,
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
    parties_of(&NAMES, 2)
}

/// Cosigners of a `required`-of-`names.len()` wallet; the first is the coordinator.
fn parties_of(names: &[&str], required: u8) -> Vec<Party> {
    let ids: Vec<_> = names.iter().map(|n| identity(n)).collect();
    ids.iter()
        .map(|id| {
            let dir = TempDir::new().unwrap();
            let home: &'static Home = Box::leak(Box::new(Home::open(dir.path()).unwrap()));
            let terms = terms_k(&ids, "Treasury", &"ab".repeat(16), required);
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
    settle(&net, &mut p).await;
    assert!(p.iter().all(|p| p.phase() == Phase::Active));
    (net, p)
}

/// Rounds of everyone, until nothing is in flight.
async fn settle(net: &Net, p: &mut [Party]) {
    for _ in 0..10 {
        for party in p.iter_mut() {
            party.round(net).await;
        }
    }
}

/// Takes the frames out of `who`'s mailbox and decrypts them, for changing
/// them on the way. Changing a signed frame needs someone who can encrypt
/// to `who`, which anyone with `who`'s card can.
fn take_mail(net: &Net, who: &Party) -> Vec<Vec<u8>> {
    let name = who.wallet.identity.card().mailbox();
    let sealed = net.0.borrow_mut().remove(name).unwrap_or_default();
    sealed
        .iter()
        .map(|s| decrypt(who.wallet.identity, who.wallet.session.terms.network, s).unwrap())
        .collect()
}

/// Encrypts frames to `who`, and puts them into its mailbox.
fn put_mail(net: &Net, who: &Party, frames: Vec<Vec<u8>>) {
    let card = who.wallet.identity.card();
    let sealed = frames.iter().map(|f| encrypt(card, f).unwrap());
    let name = card.mailbox().to_owned();
    net.0.borrow_mut().entry(name).or_default().extend(sealed);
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
        Kind::KeyBatch | Kind::Refuse => PolicyId::NONE,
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
    for _ in 0..8 {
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
        let policy = party.wallet.session.policy().unwrap();
        assert_eq!(*party.model.accepted.borrow(), [DevtoolId::of(policy)]);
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
    settle(&net, &mut p).await;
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
    for party in &p {
        let mut mail = take_mail(&net, party);
        mail.retain(|f| Frame::parse(f).unwrap().header.kind == Kind::KeyBatch);
        put_mail(&net, party, mail);
    }
    (net, p)
}

fn propose_to(p: &[Party], net: &Net, to: usize, policy: &[u8]) {
    let alice = &p[0].wallet;
    let envelope = Envelope {
        kind: Kind::PolicyProposal,
        network: Network::Regtest,
        session: alice.session.terms.id(),
        policy: PolicyId::of(policy).unwrap(),
        recipient: p[to].me(),
        seq: 2,
        created: 0,
    };
    let frames = seal(alice.identity, &envelope, policy).unwrap();
    put_mail(net, &p[to], frames);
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
    let evil = model_policy(&p[0].wallet.session.terms.name, 2, &batches);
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
    let name = p[0].wallet.session.terms.name.clone();
    propose_to(&p, &net, 1, &model_policy(&name, 1, &batches));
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
        let frames = forge(alice, &session, p[i].me(), Kind::KeyBatch, 1, &own);
        put_mail(&net, &p[i], frames);
        propose_to(&p, &net, i, &model_policy(&session.terms.name, 2, &batches));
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
    // Their refusals carry the batch frame that each got from Alice: two
    // different batches, both signed by her. Each of them now names her.
    settle(&net, &mut p[1..]).await;
    for i in [1, 2] {
        assert_eq!(p[i].wallet.session.caught(), ["Alice"]);
    }
}

#[tokio::test]
async fn only_the_coordinator_proposes_a_policy() {
    let (_, mut p) = batches_exchanged().await;
    let (bob, s, carol) = (p[1].wallet.identity, p[1].wallet.session.clone(), p[2].me());
    let batches: Vec<_> = NAMES.iter().map(|n| model_batch(n)).collect();
    let policy = model_policy(&s.terms.name, 2, &batches);
    let envelope = Envelope {
        kind: Kind::PolicyProposal,
        network: Network::Regtest,
        session: s.terms.id(),
        policy: PolicyId::of(&policy).unwrap(),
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
    // Testnet and regtest share network byte 1 (ZIP 48). Any other byte,
    // 0 (Mainnet) among them, is not a frame of this version.
    envelope.seq = 62;
    let mut frame = seal(bob, &envelope, b"pczt").unwrap().remove(0);
    for byte in [0, 2] {
        frame[6] = byte;
        assert_eq!(p[0].wallet.session.ingest(&frame), Err(Reject::Malformed));
    }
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
    let caught = Err(Reject::Equivocation("Bob".into(), Kind::PolicyAck));
    assert_eq!(p[0].wallet.session.ingest(&frame[0]), caught);
    // Bob is caught, so no new address is shown; but Alice said Ready, so she
    // still proposes and signs: one cosigner cannot lock the coins in it.
    assert_eq!(p[0].wallet.session.caught(), ["Bob"]);
    assert_eq!(p[0].phase(), Phase::Active);
    assert_eq!(
        p[0].wallet.session.address_policy().unwrap_err(),
        NotUsable::Equivocated("Bob".into())
    );
    assert!(p[0].wallet.session.signing_policy().is_ok());
}

#[tokio::test]
async fn a_second_key_batch_during_the_setup_ends_it() {
    let p = parties();
    let (bob, s) = (p[1].wallet.identity, p[1].wallet.session.clone());
    let mut alice = p[0].wallet.session.clone();
    let batch = |seq| forge(bob, &s, p[0].me(), Kind::KeyBatch, seq, &model_batch("Bob")).remove(0);
    assert_eq!(alice.ingest(&batch(1)), Ok(Some(Kind::KeyBatch)));
    let caught = Err(Reject::Equivocation("Bob".into(), Kind::KeyBatch));
    assert_eq!(alice.ingest(&batch(2)), caught);
    assert_eq!(alice.phase(), Phase::Refused);
    assert_eq!(alice.caught(), ["Bob"]);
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
    // Testnet and regtest share a network byte (ZIP 48), so they are not
    // told apart here; the join code separates any two setups.
    let mut on_test = base();
    on_test.network = Network::Test;
    assert_eq!(on_test.checked().unwrap().id(), id);
    let changes: [fn(&mut Terms); 5] = [
        |t| t.name = "Treasurz".into(),
        |t| t.required = 3,
        |t| t.keys = 2,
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

// ---- Equivocation and the Ready round (REVIEW.md H1) ----------------------

/// The attack of REVIEW.md H1: Carol acknowledges the right batches to Alice
/// and other batches to Bob. Without the Ready round, Alice showed an address
/// and Bob refused for good. Now nobody ever shows an address, and both
/// honest cosigners name Carol, from two acknowledgements that she signed.
#[tokio::test]
async fn split_acknowledgements_never_show_an_address_and_name_the_cheater() {
    let (net, mut p) = (Net::default(), parties());
    for _ in 0..2 {
        for party in p.iter_mut() {
            party.round(&net).await;
        }
    }
    assert!(p.iter().all(|x| x.wallet.session.has_acknowledged()));
    let carol = p[2].me();
    assert!(!p[1].wallet.session.received(&carol).1);
    let s = p[2].wallet.session.clone();
    let mut swapped = 0;
    let mail: Vec<Vec<u8>> = take_mail(&net, &p[1])
        .into_iter()
        .flat_map(|f| {
            let h = Frame::parse(&f).unwrap().header;
            if h.sender != carol || h.kind != Kind::PolicyAck {
                return vec![f];
            }
            let mut digests: Vec<BatchDigest> = s
                .all_batches()
                .unwrap()
                .iter()
                .map(|(_, b)| BatchDigest::of(b))
                .collect();
            digests[0] = BatchDigest([7; 32]);
            let id = s.policy_id().unwrap();
            let other = PolicyAck::sign(p[2].wallet.identity, s.terms.id(), id, digests).unwrap();
            swapped += 1;
            forge(
                p[2].wallet.identity,
                &s,
                p[1].me(),
                Kind::PolicyAck,
                h.seq,
                &other.encode(),
            )
        })
        .collect();
    assert_eq!(swapped, 1);
    put_mail(&net, &p[1], mail);
    settle(&net, &mut p).await;
    for party in &p {
        assert!(party.wallet.address_policy_file().is_err());
        assert!(party.wallet.usable_policy_file().is_err());
        assert_ne!(party.phase(), Phase::Active);
    }
    assert_eq!(p[1].phase(), Phase::Refused);
    for i in [0, 1] {
        assert_eq!(p[i].wallet.session.caught(), ["Carol"], "cosigner {i}");
    }
    // Alice said Ready before she knew, and still waits for Bob's, which never comes.
    assert!(p[0].wallet.session.said_ready());
    assert!(matches!(
        p[0].wallet.session.usable_policy(),
        Err(NotUsable::NotReady(_))
    ));
}

/// Carol is honest up to the Ready round, then sends Bob a Ready statement
/// that carries a second acknowledgement of her own. Bob and Alice catch her.
/// Alice may have seen n Ready statements already, so the coins must stay
/// spendable: Alice can still propose and Bob can still sign, but no new
/// address is shown.
#[tokio::test]
async fn equivocation_in_the_ready_round_is_caught_and_the_coins_stay_spendable() {
    let (net, mut p) = (Net::default(), parties());
    for _ in 0..8 {
        for party in p.iter_mut() {
            party.round(&net).await;
        }
        if p[2].wallet.session.said_ready() {
            break;
        }
    }
    assert!(p[2].wallet.session.said_ready());
    let (carol, s) = (p[2].wallet.identity, p[2].wallet.session.clone());
    let fingerprints = s.terms.fingerprints();
    let index = fingerprints.iter().position(|f| *f == p[2].me()).unwrap();
    // Carol's Ready to Bob is held back until Bob said Ready himself, and
    // then replaced.
    let (carols, rest): (Vec<_>, Vec<_>) = take_mail(&net, &p[1]).into_iter().partition(|f| {
        let h = Frame::parse(f).unwrap().header;
        h.sender == p[2].me() && h.kind == Kind::Ready
    });
    assert_eq!(carols.len(), 1);
    put_mail(&net, &p[1], rest);
    while !p[1].wallet.session.said_ready() {
        for i in [0, 1] {
            p[i].round(&net).await;
        }
    }
    let frame = Frame::parse(&carols[0]).unwrap();
    let mut ready = Ready::decode(frame.chunk, 3).unwrap();
    let mut digests = ready.acks[index].batches.clone();
    digests.reverse();
    ready.acks[index] = PolicyAck::sign(carol, s.terms.id(), ready.policy, digests).unwrap();
    let second = Ready::sign(carol, s.terms.id(), &fingerprints, ready.policy, ready.acks).unwrap();
    let seq = frame.header.seq;
    put_mail(
        &net,
        &p[1],
        forge(carol, &s, p[1].me(), Kind::Ready, seq, &second.encode()),
    );
    settle(&net, &mut p).await;

    for i in [0, 1] {
        let w = &p[i].wallet;
        assert_eq!(w.session.caught(), ["Carol"], "cosigner {i}");
        assert!(
            w.session.refused().is_none(),
            "cosigner {i} said Ready, so it never refuses"
        );
        assert_eq!(
            w.session.address_policy().unwrap_err(),
            if i == 0 {
                NotUsable::Equivocated("Carol".into())
            } else {
                NotUsable::NotReady(vec!["Carol".into()])
            }
        );
        assert!(w.address_policy_file().is_err());
        assert!(w.session.signing_policy().is_ok());
    }
    // Bob never saw the same Ready statements as the others, so he cannot
    // propose; Alice can, and Bob signs.
    assert!(p[1].wallet.session.usable_policy().is_err());
    let alice = p[0].wallet.identity;
    let id = p[0]
        .wallet
        .session
        .add_own_proposal(1, b"pczt".to_vec())
        .unwrap();
    p[0].wallet
        .session
        .broadcast(alice, Kind::PcztProposal, 1, b"pczt")
        .unwrap();
    settle(&net, &mut p).await;
    assert!(p[1].wallet.session.proposal(id).is_some());
    assert!(p[1]
        .wallet
        .session
        .add_own_copy(id, b"signed".to_vec())
        .is_ok());
}

/// Evidence is checked on receipt: an accusation must carry two messages that
/// the accused really signed and that contradict each other.
#[tokio::test]
async fn an_accusation_needs_real_evidence() {
    let (_, mut p) = ready().await;
    let (bob, s, alice, carol) = (
        p[1].wallet.identity,
        p[1].wallet.session.clone(),
        p[0].me(),
        p[2].me(),
    );
    let id = s.policy_id().unwrap();
    let digests: Vec<_> = roster_batches(&s)
        .iter()
        .map(|(_, b)| BatchDigest::of(b))
        .collect();
    let mut other = digests.clone();
    other.reverse();
    // Bob signs both "acknowledgements of Carol" himself.
    let forged = Refuse {
        reason: RefuseReason::Equivocation,
        accused: Some(carol),
        evidence: vec![
            Evidence::Ack(
                carol,
                PolicyAck::sign(bob, s.terms.id(), id, digests).unwrap(),
            ),
            Evidence::Ack(
                carol,
                PolicyAck::sign(bob, s.terms.id(), id, other.clone()).unwrap(),
            ),
        ],
    };
    let frame = forge(bob, &s, alice, Kind::Refuse, 80, &forged.encode()).remove(0);
    let got = p[0].wallet.session.ingest(&frame);
    assert_eq!(got, Err(Reject::BadBody("Bob".into(), Kind::Refuse)));
    assert!(p[0].wallet.session.caught().is_empty());
    assert!(p[0].wallet.session.peer_refusals().is_empty());
    // A real second acknowledgement of Carol's is evidence, whoever passes it on.
    let real = Refuse {
        reason: RefuseReason::Equivocation,
        accused: Some(carol),
        evidence: vec![Evidence::Ack(
            carol,
            PolicyAck::sign(p[2].wallet.identity, s.terms.id(), id, other).unwrap(),
        )],
    };
    let frame = forge(bob, &s, alice, Kind::Refuse, 81, &real.encode()).remove(0);
    assert_eq!(p[0].wallet.session.ingest(&frame), Ok(Some(Kind::Refuse)));
    assert_eq!(p[0].wallet.session.caught(), ["Carol"]);
}

#[tokio::test]
async fn honest_wallets_of_2_of_3_and_3_of_5_complete() {
    let five = ["Alice", "Bob", "Carol", "Dave", "Erin"];
    for (names, k) in [(&NAMES[..], 2), (&five[..], 3)] {
        let (net, mut p) = (Net::default(), parties_of(names, k));
        settle(&net, &mut p).await;
        let ids: Vec<_> = p
            .iter()
            .map(|x| x.wallet.session.address_policy().unwrap().1)
            .collect();
        assert!(ids.iter().all(|id| *id == ids[0]));
        for x in &p {
            assert_eq!(x.phase(), Phase::Active);
            assert!(x.wallet.session.caught().is_empty());
            assert!(x.wallet.session.peer_refusals().is_empty());
            assert_eq!(x.wallet.session.rejections(), [] as [String; 0]);
            assert!(x.wallet.address_policy_file().is_ok());
            let policy = x.wallet.session.policy().unwrap();
            assert_eq!(*x.model.accepted.borrow(), [DevtoolId::of(policy)]);
        }
    }
}

#[tokio::test]
async fn the_outbox_keeps_only_frames_not_yet_confirmed() {
    let (_, p) = ready().await;
    for x in &p {
        let kinds: Vec<_> = x.wallet.session.outbox.iter().map(|o| o.kind).collect();
        // Each other cosigner said Ready, which needs every setup message.
        assert!(!kinds.iter().any(|k| matches!(
            k,
            Some(Kind::KeyBatch | Kind::PolicyProposal | Kind::PolicyAck)
        )));
        assert_eq!(kinds, [Some(Kind::Ready), Some(Kind::Ready)]);
    }
}

// ---- Smaller rules of REVIEW.md -------------------------------------------

#[test]
fn a_key_batch_under_another_name_is_refused_and_names_its_sender() {
    let p = parties();
    let (bob, s) = (p[1].wallet.identity, p[1].wallet.session.clone());
    let mut alice = p[0].wallet.session.clone();
    let frame = forge(bob, &s, p[0].me(), Kind::KeyBatch, 1, &model_batch("Carol")).remove(0);
    let got = alice.ingest(&frame);
    assert_eq!(got, Err(Reject::BadBody("Bob".into(), Kind::KeyBatch)));
    assert_eq!(alice.phase(), Phase::Refused);
    let why = alice.refused().unwrap();
    assert!(
        why.starts_with("Bob sent a key batch with another name"),
        "{why}"
    );
}

#[tokio::test]
async fn a_status_must_name_a_proposal_of_this_policy() {
    let (_, mut p) = ready().await;
    let (bob, s, alice) = (p[1].wallet.identity, p[1].wallet.session.clone(), p[0].me());
    let unknown = Status::broadcast(ProposalId([3; 32]), vec![1; 32]).encode();
    let frame = forge(bob, &s, alice, Kind::Status, 70, &unknown).remove(0);
    let got = p[0].wallet.session.ingest(&frame);
    assert_eq!(got, Err(Reject::BadBody("Bob".into(), Kind::Status)));
    let envelope = Envelope {
        kind: Kind::Status,
        network: Network::Regtest,
        session: s.terms.id(),
        policy: PolicyId([9; 32]),
        recipient: alice,
        seq: 71,
        created: 0,
    };
    let frame = seal(bob, &envelope, &unknown).unwrap().remove(0);
    let got = p[0].wallet.session.ingest(&frame);
    assert_eq!(got, Err(Reject::OtherPolicy("Bob".into())));
    assert_eq!(p[0].wallet.session.reported_txid(ProposalId([3; 32])), None);
}

// ---- Limits (REVIEW.md M2 and M3) ------------------------------------------

/// A cosigner floods another with large proposals and incomplete messages.
/// Each is rejected with a clear error once its share is full, the state stays
/// within its limits, and other cosigners' messages still get in.
#[tokio::test]
async fn a_cosigner_cannot_grow_the_state_past_its_limits() {
    let (_, mut p) = ready().await;
    let (bob, s, alice) = (p[1].wallet.identity, p[1].wallet.session.clone(), p[0].me());
    let mut full = 0;
    for i in 0..40u64 {
        let mut pczt = vec![0u8; MAX_PCZT];
        pczt[..8].copy_from_slice(&i.to_le_bytes());
        for f in forge(bob, &s, alice, Kind::PcztProposal, 100 + i, &pczt) {
            if let Err(Reject::Full(who, why)) = p[0].wallet.session.ingest(&f) {
                assert_eq!(who, "Bob");
                assert!(why.contains(&MAX_SENDER_BYTES.to_string()), "{why}");
                full += 1;
                break;
            }
        }
    }
    assert!(full >= 30, "{full}");
    // Only first chunks of large messages: none ever completes.
    for i in 0..10u64 {
        let big = vec![i as u8; zunker_cosign::frame::MAX_PAYLOAD];
        let first = forge(bob, &s, alice, Kind::Refuse, 200 + i, &big).remove(0);
        let _ = p[0].wallet.session.ingest(&first);
    }
    let a = &p[0].wallet.session;
    assert!(a.sender_bytes(&p[1].me()) <= MAX_SENDER_BYTES);
    assert!(a.stored_bytes() <= MAX_STORED_BYTES);
    assert!(a
        .rejections()
        .iter()
        .any(|r| r.contains("rejected a message of Bob")));
    assert!(a.proposals().len() <= MAX_SENDER_BYTES / MAX_PCZT);
    let _ = MAX_PARTIAL;
    // The saved state is within twice Bob's share, plus the setup.
    p[0].wallet.save().unwrap();
    let path = p[0].wallet.file("session.json").unwrap();
    let size = std::fs::metadata(path).unwrap().len() as usize;
    assert!(size <= 2 * MAX_SENDER_BYTES + 2 * 1024 * 1024, "{size}");
    assert!(size < MAX_SESSION_JSON);
    // Carol's share is her own.
    let carol = p[2].wallet.identity;
    let frame = forge(carol, &s, alice, Kind::PcztProposal, 50, b"small").remove(0);
    assert_eq!(
        p[0].wallet.session.ingest(&frame),
        Ok(Some(Kind::PcztProposal))
    );
}

/// Before a join, frames are held only from cosigners listed with `expect`,
/// and only within the quotas. A stranger's frames are deleted at once, and
/// never take the place of an expected cosigner's.
#[test]
fn strangers_cannot_crowd_out_held_messages_of_expected_cosigners() {
    let dir = TempDir::new().unwrap();
    let home = Home::open(dir.path()).unwrap();
    let (dave, mallory) = (identity("Dave"), identity("Mallory"));
    home.expect("Later", vec![dave.card().clone()]).unwrap();
    let frame = |who: &Identity, session: u8, seq: u64| {
        let envelope = Envelope {
            kind: Kind::KeyBatch,
            network: Network::Regtest,
            session: SessionId([session; 32]),
            policy: PolicyId::NONE,
            recipient: Fingerprint([1; 32]),
            seq,
            created: 0,
        };
        seal(who, &envelope, b"batch").unwrap().remove(0)
    };
    let mut frames = Vec::new();
    for i in 0..300u64 {
        if i % 100 == 0 {
            frames.push(frame(dave, 7, i + 1));
        }
        frames.push(frame(mallory, i as u8, 1));
    }
    // Mallory's signature under Dave's fingerprint.
    let mut posing = frame(mallory, 7, 9);
    posing[7 + 64..7 + 96].copy_from_slice(&dave.card().fingerprint().0);
    frames.push(posing);
    home.journal(&frames).unwrap();
    let held = home.keep_held(&home.known_cards().unwrap()).unwrap();
    assert_eq!((held.kept, held.unknown, held.over_quota), (3, 301, 0));
    // Dave himself is held to his quota; his oldest frames stay.
    let flood: Vec<_> = (0..100u64).map(|i| frame(dave, 8, 1000 + i)).collect();
    home.journal(&flood).unwrap();
    let held = home.keep_held(&home.known_cards().unwrap()).unwrap();
    assert_eq!(held.kept, MAX_HELD_PER_SENDER);
    assert_eq!(held.over_quota, 103 - MAX_HELD_PER_SENDER);
    let first: Vec<_> = home
        .inbox()
        .unwrap()
        .iter()
        .map(|f| {
            Frame::parse(&std::fs::read(f).unwrap())
                .unwrap()
                .header
                .session
        })
        .take(3)
        .collect();
    assert_eq!(first, [SessionId([7; 32]); 3]);
    // Once joined, nobody is expected any more.
    home.joined("Later").unwrap();
    assert!(home.known_cards().unwrap().is_empty());
}

// ---- Encryption (SPEC.md section 5.1, REVIEW.md M4) -----------------------

/// Everything a server or the network sees of a setup is encrypted: each
/// deposit is an encrypted frame of version 3, it holds no key batch in
/// clear, and only the cosigner it names can decrypt it.
#[tokio::test]
async fn frames_travel_encrypted_to_their_recipient_only() {
    let (net, mut p) = (Net::default(), parties());
    let mut seen = 0;
    for _ in 0..4 {
        for i in 0..p.len() {
            p[i].round(&net).await;
            let batches: Vec<Vec<u8>> = p.iter().map(|x| x.model.own.borrow().clone()).collect();
            for (mailbox, mail) in net.0.borrow().iter() {
                let owner = p
                    .iter()
                    .find(|x| x.wallet.identity.card().mailbox() == mailbox)
                    .unwrap();
                for sealed in mail {
                    assert_eq!(&sealed[..5], b"ZCSE\x03");
                    for batch in batches.iter().filter(|b| !b.is_empty()) {
                        assert!(!sealed.windows(batch.len()).any(|w| w == &batch[..]));
                    }
                    let frame = decrypt(
                        owner.wallet.identity,
                        owner.wallet.session.terms.network,
                        sealed,
                    )
                    .unwrap();
                    assert_eq!(Frame::parse(&frame).unwrap().header.recipient, owner.me());
                    for other in p.iter().filter(|x| x.me() != owner.me()) {
                        assert!(decrypt(
                            other.wallet.identity,
                            other.wallet.session.terms.network,
                            sealed
                        )
                        .is_err());
                    }
                    seen += 1;
                }
            }
        }
    }
    assert!(seen > 12, "{seen}");
    settle(&net, &mut p).await;
    assert!(p.iter().all(|x| x.phase() == Phase::Active));
}

/// A ciphertext for Bob, put into Carol's mailbox, is rejected. So is the frame
/// inside it, that Bob decrypted and encrypted to Carol: under its own
/// header it is not for her, and under a header that names her it is not
/// what Alice signed.
#[tokio::test]
async fn a_ciphertext_for_one_cosigner_cannot_be_redirected_to_another() {
    let (net, mut p) = ready().await;
    let alice = p[0].wallet.identity;
    let s = p[0].wallet.session.clone();
    let to_bob = forge(alice, &s, p[1].me(), Kind::Status, 50, b"not read");
    let sealed = encrypt(p[1].wallet.identity.card(), &to_bob[0]).unwrap();
    let carol_box = p[2].wallet.identity.card().mailbox().to_owned();
    net.0
        .borrow_mut()
        .entry(carol_box.clone())
        .or_default()
        .push(sealed);
    p[2].round(&net).await;
    assert!(p[2].rejected("an encrypted frame did not decrypt"));
    // Bob passes the decrypted frame on, with Carol as its recipient.
    let mut readdressed = to_bob[0].clone();
    let at = 7 + 96;
    readdressed[at..at + 32].copy_from_slice(&p[2].me().0);
    put_mail(&net, &p[2], vec![readdressed]);
    p[2].round(&net).await;
    assert!(p[2].rejected("the signature of Alice is invalid"));
    assert!(p[2].wallet.session.missing().is_empty());
}

/// Messages of wire version 2 are not read, and the user is told why.
#[tokio::test]
async fn messages_of_wire_version_2_are_rejected_with_a_clear_error() {
    let (net, mut p) = ready().await;
    let mut old = forge(
        p[0].wallet.identity,
        &p[0].wallet.session,
        p[1].me(),
        Kind::Status,
        60,
        b"x",
    )
    .remove(0);
    old[4] = 2;
    let bob_box = p[1].wallet.identity.card().mailbox().to_owned();
    net.0.borrow_mut().entry(bob_box).or_default().push(old);
    p[1].round(&net).await;
    let why = p[1].wallet.session.rejections().last().unwrap().clone();
    assert!(
        why.contains("wire version 2") && why.contains("only version 3"),
        "{why}"
    );
}

/// A roster card whose KEM key is not signed by its identity cannot be read,
/// so no frame is ever encrypted to such a key; a saved session with one does
/// not load.
#[test]
fn a_session_with_an_unsigned_kem_key_does_not_load() {
    let p = parties();
    let mut json: serde_json::Value = serde_json::to_value(&p[0].wallet.session).unwrap();
    let card = json["terms"]["roster"][1].as_str().unwrap().to_owned();
    let mut card: serde_json::Value = serde_json::from_str(&card).unwrap();
    // Another cosigner's KEM key: the roster is in no fixed order.
    let other = p
        .iter()
        .map(|x| hex::encode(x.wallet.identity.kem().public_key().as_bytes()))
        .find(|k| card["kem_key"].as_str() != Some(k))
        .unwrap();
    card["kem_key"] = other.into();
    json["terms"]["roster"][1] = card.to_string().into();
    let err = serde_json::from_value::<Session>(json).unwrap_err();
    assert!(err.to_string().contains("not signed"), "{err}");
}

/// A frame that cannot be encrypted (here: the recipient's KEM key has
/// expired) stops `flush` with an error, but what was delivered before it is
/// saved first, so that nothing is sent twice.
#[tokio::test]
async fn flush_saves_what_it_delivered_before_an_encryption_error() {
    let mut p = parties();
    // Carol's KEM key expired long ago.
    let expired: &'static Identity =
        Box::leak(Box::new(Identity::generate_at("Carol", 0).unwrap()));
    let bob = p[1].me();
    let alice = &mut p[0].wallet;
    let mut terms = alice.session.terms.clone();
    for card in terms.roster.iter_mut() {
        if card.name() == "Carol" {
            *card = expired.card().clone();
        }
    }
    let session = Session::new(terms, alice.session.me, DevtoolConfig::default()).unwrap();
    alice.home.save(&session).unwrap();
    alice.session = session;
    let identity = alice.identity;
    let carol = expired.card().fingerprint();
    alice
        .session
        .send(identity, bob, Kind::Status, PolicyId::NONE, 0, b"to Bob")
        .unwrap();
    alice
        .session
        .send(
            identity,
            carol,
            Kind::Status,
            PolicyId::NONE,
            0,
            b"to Carol",
        )
        .unwrap();
    let net = Net::default();
    let mut channel = MemChannel {
        net: net.clone(),
        me: identity.card().mailbox().to_owned(),
    };
    let err = alice.flush(&mut channel).await.unwrap_err();
    assert!(err.to_string().contains("has expired"), "{err}");
    let saved = alice.home.load("Treasury").unwrap();
    let delivered: Vec<_> = saved.outbox.iter().map(|o| (o.to, o.delivered)).collect();
    assert_eq!(delivered, [(bob, true), (carol, false)]);
    assert_eq!(net.0.borrow().values().map(Vec::len).sum::<usize>(), 1);
}

// ---- Limits and bindings of SPEC.md sections 4 and 6 -----------------------

/// A Refuse is bound to no policy, or to the receiver's own.
#[tokio::test]
async fn a_refusal_bound_to_another_policy_is_rejected() {
    let (_, mut p) = ready().await;
    let (bob, s, alice) = (p[1].wallet.identity, p[1].wallet.session.clone(), p[0].me());
    let own = p[0].wallet.session.policy_id().unwrap();
    let refuse = Refuse {
        reason: RefuseReason::PolicyMismatch,
        accused: None,
        evidence: vec![],
    }
    .encode();
    let send = |policy: PolicyId, seq: u64| {
        let envelope = Envelope {
            kind: Kind::Refuse,
            network: Network::Regtest,
            session: s.terms.id(),
            policy,
            recipient: alice,
            seq,
            created: 0,
        };
        seal(bob, &envelope, &refuse).unwrap().remove(0)
    };
    let got = p[0].wallet.session.ingest(&send(PolicyId([9; 32]), 70));
    assert_eq!(got, Err(Reject::OtherPolicy("Bob".into())));
    assert!(p[0].wallet.session.peer_refusals().is_empty());
    assert_eq!(
        p[0].wallet.session.ingest(&send(own, 71)),
        Ok(Some(Kind::Refuse))
    );
    assert_eq!(
        p[0].wallet.session.ingest(&send(PolicyId::NONE, 72)),
        Ok(Some(Kind::Refuse))
    );
    assert_eq!(p[0].wallet.session.peer_refusals().len(), 1);
}

/// Every kind has an exact largest payload, checked before anything is stored.
#[tokio::test]
async fn messages_over_the_size_of_their_kind_are_rejected() {
    let (_, mut p) = ready().await;
    let (bob, s, alice) = (p[1].wallet.identity, p[1].wallet.session.clone(), p[0].me());
    let n = s.terms.roster.len();
    let ack = 32 + 32 * n + 3373;
    let limits = [
        (Kind::PolicyAck, ack),
        (Kind::Ready, 32 + n * ack + 3373),
        (Kind::SignedCopy, 32 + MAX_PCZT),
        (Kind::Status, 1 + 32 + 32 + 200),
    ];
    for (seq, (kind, max)) in (80..).zip(limits) {
        let envelope = Envelope {
            kind,
            network: Network::Regtest,
            session: s.terms.id(),
            policy: s.policy_id().unwrap(),
            recipient: alice,
            seq,
            created: 0,
        };
        let over = seal(bob, &envelope, &vec![b'a'; max + 1]).unwrap();
        let got = p[0].wallet.session.ingest(&over[0]);
        assert_eq!(got, Err(Reject::BadBody("Bob".into(), kind)), "{kind:?}");
    }
}

#[test]
fn thresholds_and_key_counts_are_bounded() {
    let ids: Vec<_> = NAMES.iter().map(|n| identity(n)).collect();
    let base = || terms(&ids, "Treasury", &"ab".repeat(16));
    for (required, keys, err) in [
        (0, 3, TermsError::Threshold(0, 3)),
        (4, 3, TermsError::Threshold(4, 3)),
        (2, 0, TermsError::Keys),
        (2, 101, TermsError::Keys),
    ] {
        let mut t = base();
        t.required = required;
        t.keys = keys;
        assert_eq!(t.checked().unwrap_err(), err);
    }
    for (required, keys) in [(1, 1), (3, 100)] {
        let mut t = base();
        t.required = required;
        t.keys = keys;
        assert!(t.checked().is_ok());
    }
}
