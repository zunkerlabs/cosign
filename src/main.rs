//! The `zunker-cosign` command.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use zunker_cosign::channel::{PostArgs, PostChannel};
use zunker_cosign::driver::{show_policy, Round, Wallet};
use zunker_cosign::frame::Network;
use zunker_cosign::identity::{Card, Fingerprint};
use zunker_cosign::multisig::{pin_devtool, Devtool, DevtoolConfig, DevtoolId};
use zunker_cosign::session::{Phase, Session, Terms};
use zunker_cosign::store::Home;

/// Set up and use a post-quantum threshold wallet with cosigners you know, over
/// Zunker Post. TESTNET AND REGTEST ONLY: the cryptography is not reviewed.
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// This cosigner's home directory. It holds a secret identity.
    #[arg(
        long,
        env = "ZUNKER_COSIGN_HOME",
        global = true,
        default_value = ".zunker-cosign"
    )]
    home: PathBuf,
    #[command(flatten)]
    post: PostArgs,
    #[command(subcommand)]
    command: Command,
}

// Parsed once per process, so its size does not matter.
#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
enum Command {
    /// Create this cosigner's identity, or show it: the card to give to the
    /// others, and the fingerprint to tell them over another channel.
    Identity {
        /// Create an identity with this name.
        #[arg(long)]
        name: Option<String>,
        /// Write the card to this file.
        #[arg(long)]
        card: Option<PathBuf>,
    },
    /// Start a wallet as its coordinator. Prints the join code for the others.
    Init {
        #[command(flatten)]
        setup: Setup,
    },
    /// Join a wallet that a coordinator started.
    Join {
        #[command(flatten)]
        setup: Setup,
        /// The coordinator's card and fingerprint, as for --cosigner.
        #[arg(long, value_name = "CARD=FINGERPRINT")]
        coordinator: Peer,
        /// The join code that the coordinator's `init` printed.
        #[arg(long)]
        code: String,
    },
    /// Before you join a wallet: list its cosigners, so that their messages are
    /// kept until you join. Messages from senders this home does not know are
    /// deleted on arrival.
    Expect {
        #[command(flatten)]
        which: Which,
        /// A cosigner of that wallet, the coordinator too: its card file and
        /// the fingerprint that it told you itself.
        #[arg(long = "cosigner", value_name = "CARD=FINGERPRINT", required = true)]
        cosigners: Vec<Peer>,
    },
    /// Fetch messages, take the next setup steps, and show the wallet.
    Status {
        #[command(flatten)]
        which: Which,
        #[command(flatten)]
        wait: Wait,
        /// Wait until the setup is complete.
        #[arg(long)]
        wait_ready: bool,
        /// Only show what is here; use no network.
        #[arg(long, conflicts_with_all = ["wait_ready", "resend"])]
        offline: bool,
        /// Send every message of this wallet again. The others ignore those they have.
        #[arg(long)]
        resend: bool,
        /// Change the lightwalletd server.
        #[arg(long, value_name = "HOST:PORT")]
        server: Option<String>,
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show an address of the wallet. Payments to it need k cosigners to spend.
    Address {
        #[command(flatten)]
        which: Which,
        /// The index of the address.
        #[arg(long, default_value_t = 0)]
        index: u32,
        /// Confirm that you stored a copy of the policy file apart from this
        /// machine. The seed alone cannot recover an address.
        #[arg(long)]
        policy_backed_up: bool,
    },
    /// Propose to spend every coin of one address, and send the PCZT to the others.
    Propose {
        #[command(flatten)]
        which: Which,
        /// The index of the address that holds the coins.
        #[arg(long, default_value_t = 0)]
        index: u32,
        /// The transparent address that receives the coins, minus the fee.
        #[arg(long)]
        to: String,
    },
    /// Check and sign a proposal, and send the signed copy to the others.
    Sign {
        #[command(flatten)]
        which: Which,
        #[command(flatten)]
        proposal: ProposalArg,
        /// Sign without asking. Only for scripts that check the payments.
        #[arg(long)]
        yes: bool,
    },
    /// Make the transaction from k signed copies, and submit it.
    Finalize {
        #[command(flatten)]
        which: Which,
        #[command(flatten)]
        proposal: ProposalArg,
        /// Use the copy of this cosigner. Give it k times. Default: the first k.
        #[arg(long = "signer", value_name = "NAME")]
        signers: Vec<String>,
        /// Only write the transaction file.
        #[arg(long)]
        no_broadcast: bool,
    },
}

#[derive(Args)]
struct Which {
    /// The name of the threshold wallet.
    #[arg(long)]
    wallet: String,
}

#[derive(Args)]
struct ProposalArg {
    /// The start of the proposal's ID. Needed if there are several.
    #[arg(long, value_name = "ID")]
    proposal: Option<String>,
}

#[derive(Args)]
struct Wait {
    /// Seconds between two fetches.
    #[arg(long, default_value_t = 20)]
    poll: u64,
    /// Give up waiting after this many seconds. The setup can be continued later.
    #[arg(long)]
    timeout: Option<u64>,
}

/// What every cosigner states on its own. All of it must be equal for all.
#[derive(Args)]
struct Setup {
    #[command(flatten)]
    which: Which,
    /// The agreed threshold, K-of-N, for example 2-of-3.
    #[arg(long, value_parser = threshold)]
    threshold: (u8, usize),
    /// The agreed number of keys per cosigner: the number of addresses.
    #[arg(long, default_value_t = 1)]
    keys: u32,
    /// The wallet's network. Mainnet is not supported.
    #[arg(long, value_enum)]
    network: Network,
    /// Another cosigner: its card file, and the fingerprint that this cosigner
    /// told you itself, over a channel where you know it is them.
    #[arg(long = "cosigner", value_name = "CARD=FINGERPRINT")]
    cosigners: Vec<Peer>,
    /// The zcash-devtool binary, built by scripts/build-deps.sh.
    #[arg(long, env = "ZCASH_DEVTOOL")]
    devtool: PathBuf,
    /// Your devtool wallet directory.
    #[arg(long)]
    devtool_wallet: PathBuf,
    /// The age identity file of your devtool wallet.
    #[arg(long)]
    devtool_identity: PathBuf,
    /// The lightwalletd server.
    #[arg(long, value_name = "HOST:PORT")]
    server: Option<String>,
    /// Reach the lightwalletd server directly, not over Tor. Without this,
    /// `propose` and `finalize` fail if Tor cannot be reached. A server on
    /// localhost, as on regtest, is reached directly either way.
    #[arg(long)]
    no_tor: bool,
    #[command(flatten)]
    wait: Wait,
    /// Send the key batch and return; continue with `status --wait-ready`.
    #[arg(long)]
    no_wait: bool,
}

fn threshold(s: &str) -> Result<(u8, usize), String> {
    s.split_once("-of-")
        .and_then(|(k, n)| Some((k.parse().ok()?, n.parse().ok()?)))
        .ok_or_else(|| "write the threshold as K-of-N, for example 2-of-3".to_owned())
}

/// A card whose fingerprint was compared.
#[derive(Clone)]
struct Peer(Card);

impl std::str::FromStr for Peer {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let (path, fingerprint) = s
            .rsplit_once('=')
            .ok_or("give the card file and the fingerprint: CARD=FINGERPRINT")?;
        let expected: Fingerprint = fingerprint
            .parse()
            .map_err(|e| format!("the fingerprint is malformed: {e}"))?;
        let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        let card = Card::from_json(&text).map_err(|e| format!("{path}: {e}"))?;
        if card.fingerprint() != expected {
            return Err(format!(
                "{path} is NOT the card with this fingerprint. Someone may have replaced it. Its own fingerprint is {}",
                card.fingerprint().grouped()
            ));
        }
        Ok(Peer(card))
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "error".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    let home = Home::open(&cli.home)?;
    match cli.command {
        Command::Identity { name, card } => identity(&home, name, card.as_deref()),
        Command::Expect { which, cosigners } => {
            let names: Vec<String> = cosigners.iter().map(|p| p.0.name().to_owned()).collect();
            home.expect(&which.wallet, cosigners.into_iter().map(|p| p.0).collect())?;
            println!(
                "Messages from {} are kept until you join {}.",
                names.join(", "),
                which.wallet
            );
            Ok(())
        }
        Command::Init { setup } => {
            let mut code = [0; 16];
            getrandom::fill(&mut code)
                .map_err(|_| anyhow::anyhow!("the OS random generator failed"))?;
            set_up(&cli.home, &home, &cli.post, setup, None, hex::encode(code)).await
        }
        Command::Join {
            setup,
            coordinator,
            code,
        } => set_up(&cli.home, &home, &cli.post, setup, Some(coordinator), code).await,
        Command::Status {
            which,
            wait,
            wait_ready,
            offline,
            resend,
            server,
            json,
        } => {
            let identity = home.identity()?;
            let mut w = open(&home, &identity, &which.wallet)?;
            if server.is_some() {
                w.session.devtool.server = server;
            }
            if resend {
                w.session
                    .outbox
                    .iter_mut()
                    .for_each(|o| o.delivered = false);
            }
            w.save()?;
            let mut held = Default::default();
            if !offline {
                let mut post = connect(&cli.home, &cli.post, &w).await?;
                let devtool = Devtool(w.session.devtool.clone());
                held = w.round(&mut post, &devtool).await?.held;
                if wait_ready {
                    wait_until_ready(&mut w, &mut post, &wait).await?;
                }
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&report(&w.session))?);
            } else {
                show(&w, held)?;
            }
            Ok(())
        }
        Command::Address {
            which,
            index,
            policy_backed_up,
        } => {
            let identity = home.identity()?;
            let w = open(&home, &identity, &which.wallet)?;
            let policy = w.address_policy_file()?;
            if !policy_backed_up {
                bail!(
                    "store a copy of {} away from this machine first, then add --policy-backed-up. Without it, no address can be recovered, not even with the seed",
                    policy.display()
                );
            }
            print!(
                "{}",
                Devtool(w.session.devtool.clone()).address(&policy, index)?
            );
            Ok(())
        }
        Command::Propose { which, index, to } => {
            let identity = home.identity()?;
            let (mut w, mut post, devtool) =
                ready(&cli.home, &home, &identity, &cli.post, &which).await?;
            let (id, shown) = w.propose(&devtool, index, &to)?;
            print!("{shown}");
            println!("Proposal: {id}");
            sent(w.flush(&mut post).await?)
        }
        Command::Sign {
            which,
            proposal,
            yes,
        } => {
            let identity = home.identity()?;
            let (mut w, mut post, devtool) =
                ready(&cli.home, &home, &identity, &cli.post, &which).await?;
            let id = w.find_proposal(proposal.proposal.as_deref())?;
            let from = w.session.proposal(id).context("no such proposal")?.from;
            println!("Proposal {id} by {}", w.session.name_of(&from));
            if !w.sign(&devtool, id, yes)? {
                println!("You signed this proposal before.");
            }
            sent(w.flush(&mut post).await?)
        }
        Command::Finalize {
            which,
            proposal,
            signers,
            no_broadcast,
        } => {
            let identity = home.identity()?;
            let (mut w, mut post, devtool) =
                ready(&cli.home, &home, &identity, &cli.post, &which).await?;
            let id = w.find_proposal(proposal.proposal.as_deref())?;
            let (txid, file) = w.finalize(&devtool, id, &signers, !no_broadcast)?;
            println!("Transaction ID: {txid}");
            println!("Transaction file: {}", file.display());
            if no_broadcast {
                println!("Not submitted (--no-broadcast).");
            }
            sent(w.flush(&mut post).await?)
        }
    }
}

fn sent(left: usize) -> Result<()> {
    if left > 0 {
        bail!("{left} messages are not sent yet; run `status` to try again");
    }
    Ok(())
}

fn identity(home: &Home, name: Option<String>, out: Option<&Path>) -> Result<()> {
    let identity = match &name {
        Some(name) => home.create_identity(name)?,
        None => home.identity()?,
    };
    let card = identity.card();
    if let Some(path) = out {
        std::fs::write(path, card.to_json())
            .with_context(|| format!("writing {}", path.display()))?;
        eprintln!(
            "Give {} to the other cosigners in any way. Tell each of them the fingerprint yourself, in person or on a call: it is what proves the card is yours.",
            path.display()
        );
    }
    println!("Name: {}", card.name());
    println!("Fingerprint: {}", card.fingerprint().grouped());
    Ok(())
}

fn open<'a>(
    home: &'a Home,
    identity: &'a zunker_cosign::identity::Identity,
    name: &str,
) -> Result<Wallet<'a>> {
    let session = home.load(name)?;
    if session.me != identity.card().fingerprint() {
        bail!("the wallet {name:?} belongs to another identity than the one in this home");
    }
    Ok(Wallet {
        home,
        identity,
        session,
    })
}

async fn connect(dir: &Path, post: &PostArgs, w: &Wallet<'_>) -> Result<PostChannel> {
    PostChannel::open(post, w.identity, w.session.terms.network, dir).await
}

/// Opens a wallet whose policy is usable, with the latest messages.
async fn ready<'a>(
    dir: &Path,
    home: &'a Home,
    identity: &'a zunker_cosign::identity::Identity,
    post: &PostArgs,
    which: &Which,
) -> Result<(Wallet<'a>, PostChannel, Devtool)> {
    let mut w = open(home, identity, &which.wallet)?;
    let mut channel = connect(dir, post, &w).await?;
    let devtool = Devtool(w.session.devtool.clone());
    w.round(&mut channel, &devtool).await?;
    w.session.usable_policy()?;
    Ok((w, channel, devtool))
}

async fn set_up(
    dir: &Path,
    home: &Home,
    post: &PostArgs,
    setup: Setup,
    coordinator: Option<Peer>,
    code: String,
) -> Result<()> {
    let identity = home.identity()?;
    let me = identity.card().fingerprint();
    let initiating = coordinator.is_none();
    let coordinator = coordinator.map(|Peer(card)| card);
    let coordinator_id = coordinator.as_ref().map_or(me, Card::fingerprint);
    let mut roster = vec![identity.card().clone()];
    roster.extend(coordinator);
    roster.extend(setup.cosigners.into_iter().map(|Peer(card)| card));
    let (required, n) = setup.threshold;
    if roster.len() != n {
        bail!(
            "the threshold names {n} cosigners, but you and the given cards make {}",
            roster.len()
        );
    }
    let absolute = |p: PathBuf| std::path::absolute(&p).with_context(|| p.display().to_string());
    let binary = absolute(setup.devtool)?;
    let sha256 = pin_devtool(&binary)?;
    let session = Session::new(
        Terms {
            name: setup.which.wallet,
            network: setup.network,
            required,
            keys: setup.keys,
            roster,
            coordinator: coordinator_id,
            code,
        },
        me,
        DevtoolConfig {
            binary,
            sha256,
            wallet: absolute(setup.devtool_wallet)?,
            identity: absolute(setup.devtool_identity)?,
            server: setup.server,
            no_tor: setup.no_tor,
        },
    )?;
    home.create_session(&session)?;
    home.joined(&session.terms.name)?;
    if initiating {
        println!("Join code: {}", session.terms.code);
        eprintln!(
            "Tell the others this code, the wallet name, the threshold and the number of keys. Each of them gives these to `join` itself."
        );
    }
    let mut w = Wallet {
        home,
        identity: &identity,
        session,
    };
    let mut channel = connect(dir, post, &w).await?;
    let devtool = Devtool(w.session.devtool.clone());
    w.round(&mut channel, &devtool).await?;
    if !setup.no_wait {
        wait_until_ready(&mut w, &mut channel, &setup.wait).await?;
        show(&w, Default::default())?;
    }
    Ok(())
}

/// Runs rounds until the policy is usable. An error if the setup failed.
async fn wait_until_ready(
    w: &mut Wallet<'_>,
    channel: &mut PostChannel,
    wait: &Wait,
) -> Result<()> {
    let start = Instant::now();
    let devtool = Devtool(w.session.devtool.clone());
    let mut last = None;
    loop {
        if let Some(why) = w.session.refused() {
            bail!("SETUP REFUSED: {why}. Do not use this wallet. Talk to the other cosigners");
        }
        if let Some(who) = w.session.caught().first() {
            bail!("{who} equivocated: it signed two messages that contradict each other. Do not use this wallet");
        }
        if let Some((who, why)) = w.session.peer_refusals().into_iter().next() {
            bail!("{who} refused this setup: {why}. Talk to the other cosigners and start again");
        }
        let phase = w.session.phase();
        if phase == Phase::Active {
            return Ok(());
        }
        if last.replace(phase) != Some(phase) {
            eprintln!("{}", waiting_for(&w.session, phase));
        }
        if wait
            .timeout
            .is_some_and(|t| start.elapsed() > Duration::from_secs(t))
        {
            bail!(
                "still waiting after {} s; continue with `status --wait-ready`",
                start.elapsed().as_secs()
            );
        }
        tokio::time::sleep(Duration::from_secs(wait.poll)).await;
        let Round { held, .. } = w.round(channel, &devtool).await?;
        if held.kept > 0 && phase == Phase::KeyBatches {
            eprintln!("{} messages are for another wallet setup. If a cosigner is missing, compare the name, threshold, number of keys, cosigners and join code with them.", held.kept);
        }
    }
}

fn waiting_for(s: &Session, phase: Phase) -> String {
    let missing = |pick: fn((bool, bool)) -> bool| {
        s.terms
            .roster
            .iter()
            .filter(|c| !pick(s.received(&c.fingerprint())))
            .map(|c| c.name())
            .collect::<Vec<_>>()
            .join(", ")
    };
    match phase {
        Phase::KeyBatches => format!("Waiting for the key batches of: {}", missing(|r| r.0)),
        Phase::Policy => "Waiting for the coordinator's policy".to_owned(),
        Phase::Acks => format!("Waiting for the acknowledgements of: {}", missing(|r| r.1)),
        Phase::Recording => "Recording the policy".to_owned(),
        Phase::Ready => format!(
            "Waiting for every cosigner to say it holds the same acknowledgements; Ready so far: {}",
            s.terms
                .roster
                .iter()
                .filter(|c| s.has_ready(&c.fingerprint()))
                .map(|c| c.name())
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Phase::Active => "The wallet is ready".to_owned(),
        Phase::Refused => "The setup was refused".to_owned(),
    }
}

fn report(s: &Session) -> serde_json::Value {
    serde_json::json!({
        "wallet": s.terms.name,
        "network": s.terms.network,
        "threshold": format!("{}-of-{}", s.terms.required, s.terms.roster.len()),
        "session": s.terms.id(),
        "phase": s.phase(),
        "policy_id": s.policy_id(),
        "devtool_policy_id": s.policy().map(|p| DevtoolId::of(p).to_string()),
        "refused": s.refused(),
        "cosigners": s.terms.roster.iter().map(|c| {
            let who = c.fingerprint();
            let (batch, ack) = s.received(&who);
            serde_json::json!({
                "name": c.name(), "fingerprint": who, "me": who == s.me,
                "coordinator": who == s.terms.coordinator,
                "key_batch": batch, "acknowledged": ack, "ready": s.has_ready(&who),
            })
        }).collect::<Vec<_>>(),
        "peer_refusals": s.peer_refusals(),
        "caught": s.caught(),
        "proposals": s.proposals().iter().map(|p| serde_json::json!({
            "id": p.id, "from": s.name_of(&p.from), "created": p.created,
            "signed_by": s.copies(p.id).map(|c| s.name_of(&c.from)).collect::<Vec<_>>(),
            "broadcast": s.reported_txid(p.id).map(|(who, txid)| serde_json::json!({
                "reported_by": s.name_of(&who), "txid": txid,
            })),
        })).collect::<Vec<_>>(),
        "missing_messages": s.missing(),
        "unsent": s.outbox.iter().filter(|o| !o.delivered).count(),
        "rejected": s.rejections(),
    })
}

fn show(w: &Wallet<'_>, held: zunker_cosign::store::Held) -> Result<()> {
    let s = &w.session;
    println!(
        "Wallet {} ({}-of-{}, {:?})",
        s.terms.name,
        s.terms.required,
        s.terms.roster.len(),
        s.terms.network
    );
    println!("{}", waiting_for(s, s.phase()));
    if let Some(why) = s.refused() {
        println!("  {why}");
    }
    println!("Policy ID: {}", show_policy(s.policy_id()));
    if let Some(policy) = s.policy() {
        println!("  (devtool's own ID of it: {})", DevtoolId::of(policy));
    }
    for c in &s.terms.roster {
        let who = c.fingerprint();
        let (batch, ack) = s.received(&who);
        println!(
            "  {:<32} {}  key batch {}  policy {}{}",
            c.name(),
            who.short(),
            if batch { "received" } else { "missing" },
            if ack {
                "acknowledged"
            } else {
                "not acknowledged"
            },
            if s.has_ready(&who) { "  ready" } else { "" },
        );
    }
    for who in s.caught() {
        println!("CAUGHT: {who} equivocated: it signed two messages that contradict each other. No address of this wallet is shown.");
    }
    for (who, why) in s.peer_refusals() {
        println!("{who} reports: {why}");
    }
    for p in s.proposals() {
        let signed: Vec<String> = s.copies(p.id).map(|c| s.name_of(&c.from)).collect();
        println!(
            "Proposal {} by {}: {} of {} signatures ({})",
            p.id.short(),
            s.name_of(&p.from),
            signed.len(),
            s.terms.required,
            signed.join(", ")
        );
        if let Some((who, txid)) = s.reported_txid(p.id) {
            println!("  {} reports it submitted as {txid}", s.name_of(&who));
        }
    }
    for (who, gaps) in s.missing() {
        println!("Messages {gaps:?} of {who} did not arrive; ask them to run `status --resend`");
    }
    if !s.rejections().is_empty() {
        println!("Rejected messages:");
        s.rejections().iter().for_each(|r| println!("  {r}"));
    }
    if held.kept > 0 {
        println!("{} messages are held for other wallets.", held.kept);
    }
    if held.unknown > 0 {
        println!(
            "{} messages from senders this home does not know were deleted. To join a wallet later, list its cosigners with `expect` first.",
            held.unknown
        );
    }
    if held.over_quota > 0 {
        println!(
            "{} held messages over the limits were deleted.",
            held.over_quota
        );
    }
    Ok(())
}
