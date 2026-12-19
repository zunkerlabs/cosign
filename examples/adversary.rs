//! Dishonest participants for `tests/e2e_regtest.py`. Each mode deposits
//! messages that an honest `zunker-cosign` never sends; the test then checks
//! that the honest processes reject them. Not a tool for anything else.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use zunker_cosign::channel::{Channel, PostArgs, PostChannel};
use zunker_cosign::driver::Wallet;
use zunker_cosign::encryption::encrypt;
use zunker_cosign::frame::{seal, Envelope, Frame};
use zunker_cosign::identity::{Card, Fingerprint};
use zunker_cosign::message::{encode_signed_copy, Kind};
use zunker_cosign::multisig::{Devtool, Multisig};
use zunker_cosign::session::{PolicyId, Session};
use zunker_cosign::store::Home;

#[derive(Parser)]
struct Cli {
    /// The dishonest participant's home.
    #[arg(long)]
    home: PathBuf,
    #[arg(long)]
    wallet: String,
    #[command(flatten)]
    post: PostArgs,
    #[command(subcommand)]
    mode: Mode,
}

#[derive(Subcommand)]
enum Mode {
    /// As coordinator: put another key batch in the place of VICTIM's.
    SwapBatch { victim: String, batch: PathBuf },
    /// As coordinator: give each cosigner another batch of one's own, and the
    /// policy that fits it. `init` must not have reached the server before.
    SplitPolicy { second_batch: PathBuf },
    /// Send the first KIND message to TO with one byte changed: once in the
    /// ciphertext, as on the way, and once in the content, encrypted anew, as
    /// by someone who can encrypt to TO but cannot sign as the sender.
    Tamper { to: String, kind: String },
    /// Send the first KIND message to TO again, as it was, encrypted anew.
    Replay { to: String, kind: String },
    /// As a stranger who knows a cosigner's session file: send TO a signed copy
    /// of the first proposal, once under one's own name and once under AS.
    Outsider {
        leaked: PathBuf,
        to: String,
        r#as: String,
    },
}

fn find(s: &Session, name: &str) -> Result<Card> {
    let card = s.terms.roster.iter().find(|c| c.name() == name);
    card.cloned().with_context(|| format!("no cosigner {name}"))
}

/// The policy of these batches, in roster order.
fn policy(w: &Wallet<'_>, batches: &[(Fingerprint, Vec<u8>)]) -> Result<Vec<u8>> {
    let dir = w.home.wallet_dir(&w.session.terms.name)?;
    let files = batches
        .iter()
        .map(|(who, batch)| {
            let path = dir.join(format!("evil-{}.batch", who.short()));
            std::fs::write(&path, batch)?;
            Ok(path)
        })
        .collect::<Result<Vec<_>>>()?;
    let out = dir.join("evil.policy");
    let _ = std::fs::remove_file(&out);
    let terms = &w.session.terms;
    Devtool(w.session.devtool.clone()).create(&terms.name, terms.required, &files, &out)?;
    Ok(std::fs::read(out)?)
}

fn batches(s: &Session) -> Option<Vec<(Fingerprint, Vec<u8>)>> {
    let all = s.all_batches()?;
    Some(all.into_iter().map(|(f, b)| (f, b.to_vec())).collect())
}

/// Fetches, without answering, until every key batch is here.
async fn collect(
    w: &mut Wallet<'_>,
    post: &mut PostChannel,
) -> Result<Vec<(Fingerprint, Vec<u8>)>> {
    for _ in 0..60 {
        w.receive(post).await?;
        if let Some(all) = batches(&w.session) {
            return Ok(all);
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    bail!("the key batches did not arrive")
}

/// The first frame of this home's outbox with this recipient and kind.
fn sent(s: &Session, to: &Card, kind: &str) -> Result<Vec<u8>> {
    s.outbox
        .iter()
        .filter(|o| o.to == to.fingerprint())
        .map(|o| &o.frame.0)
        .find(|f| Frame::parse(f).is_some_and(|f| format!("{:?}", f.header.kind) == kind))
        .cloned()
        .with_context(|| format!("no {kind} was sent to {}", to.name()))
}

/// Encrypts a frame to `to`, and deposits it.
async fn deposit(post: &mut PostChannel, to: &Card, frame: &[u8]) -> Result<()> {
    post.send(to.mailbox(), &encrypt(to, frame)?).await
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let home = Home::open(&cli.home)?;
    let identity = home.identity()?;
    let source: &Path = match &cli.mode {
        Mode::Outsider { leaked, .. } => leaked,
        _ => &cli.home,
    };
    let text = std::fs::read_to_string(
        source
            .join("wallets")
            .join(&cli.wallet)
            .join("session.json"),
    )?;
    let session: Session = serde_json::from_str(&text)?;
    let mut post =
        PostChannel::open(&cli.post, &identity, session.terms.network, &cli.home).await?;
    let mut w = Wallet {
        home: &home,
        identity: &identity,
        session,
    };
    match cli.mode {
        Mode::SwapBatch { victim, batch } => {
            let victim = find(&w.session, &victim)?.fingerprint();
            let mut all = collect(&mut w, &mut post).await?;
            let entry = all.iter_mut().find(|(who, _)| *who == victim);
            entry.context("no such batch")?.1 = std::fs::read(batch)?;
            let evil = policy(&w, &all)?;
            for to in w.session.others() {
                w.session.send(
                    &identity,
                    to,
                    Kind::PolicyProposal,
                    PolicyId::of(&evil).context("the policy has no ZIP 48 hash")?,
                    0,
                    &evil,
                )?;
            }
            w.flush(&mut post).await?;
        }
        Mode::SplitPolicy { second_batch } => {
            w.session.outbox.clear();
            let mut all = collect(&mut w, &mut post).await?;
            for (n, to) in w.session.others().into_iter().enumerate() {
                let own = all.iter_mut().find(|(who, _)| *who == w.session.me);
                let own = own.context("no own batch")?;
                if n > 0 {
                    own.1 = std::fs::read(&second_batch)?;
                }
                let batch = own.1.clone();
                let evil = policy(&w, &all)?;
                let id = PolicyId::of(&evil).context("the policy has no ZIP 48 hash")?;
                w.session
                    .send(&identity, to, Kind::KeyBatch, PolicyId::NONE, 0, &batch)?;
                w.session
                    .send(&identity, to, Kind::PolicyProposal, id, 0, &evil)?;
            }
            w.flush(&mut post).await?;
        }
        Mode::Tamper { to, kind } => {
            let to = find(&w.session, &to)?;
            let mut frame = sent(&w.session, &to, &kind)?;
            let mut sealed = encrypt(&to, &frame)?;
            let last = sealed.len() - 100;
            sealed[last] ^= 1;
            post.send(to.mailbox(), &sealed).await?;
            let chunk = Frame::parse(&frame).context("own frame")?.chunk.to_vec();
            let at = frame.windows(chunk.len()).position(|p| p == chunk);
            frame[at.context("chunk")? + chunk.len() - 1] ^= 1;
            deposit(&mut post, &to, &frame).await?;
        }
        Mode::Replay { to, kind } => {
            let to = find(&w.session, &to)?;
            let frame = sent(&w.session, &to, &kind)?;
            deposit(&mut post, &to, &frame).await?;
        }
        Mode::Outsider { to, r#as, .. } => {
            let to = find(&w.session, &to)?;
            let victim = find(&w.session, &r#as)?.fingerprint();
            let proposal = w.session.proposals().first().context("no proposal")?;
            let body = encode_signed_copy(proposal.id, &proposal.pczt.0);
            let envelope = Envelope {
                kind: Kind::SignedCopy,
                network: w.session.terms.network,
                session: w.session.terms.id(),
                policy: w.session.policy_id().context("no policy")?,
                recipient: to.fingerprint(),
                seq: 1000,
                created: 0,
            };
            let mut frame = seal(&identity, &envelope, &body)?.remove(0);
            deposit(&mut post, &to, &frame).await?;
            let own = identity.card().fingerprint().0;
            let at = frame.windows(32).position(|p| p == own).context("sender")?;
            frame[at..at + 32].copy_from_slice(&victim.0);
            deposit(&mut post, &to, &frame).await?;
        }
    }
    Ok(())
}
