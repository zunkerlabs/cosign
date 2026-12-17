//! Frames over Zunker Post. Each frame is the payload of one first Envelope to
//! the recipient's Contact Mailbox: end-to-end encrypted, padded to a size
//! class, over its own Tor circuit. SPEC.md section 2.

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use zunker_client::address::{Account, DEFAULT_EXPIRY_HOURS};
use zunker_client::client::{hours, now_secs};
use zunker_client::signed_list::{format_of, SIGNED_FORMAT};
use zunker_client::transport::{tor_with_retries, ArtiDirs, DEFAULT_SOCKS_PROXY};
use zunker_client::{Client, LoopbackTransport, RetryPolicy, ServerList, StateFile, Transport};
use zunker_core::envelope::Message;

use crate::frame::Network;
use crate::identity::Identity;

/// The Post payload type of a frame. Provisional: the ZIP has no registry yet.
pub const PAYLOAD_TYPE: u16 = 0x5A43;

/// Something that carries frames. The driver needs no more than this.
pub trait Channel {
    /// Deposits a frame in the mailbox at `to`. Success does not prove
    /// delivery: a Mailbox Server drops deposits over its quota silently.
    fn send(&mut self, to: &str, frame: &[u8]) -> impl Future<Output = Result<()>>;
    /// Fetches new frames, oldest first.
    fn receive(&mut self) -> impl Future<Output = Result<Vec<Vec<u8>>>>;
}

/// How to reach the Mailbox Servers.
#[derive(Clone, Debug, clap::Args)]
pub struct PostArgs {
    /// The Post Server List file, in the provisional format.
    #[arg(long, env = "ZUNKER_POST_SERVERS", global = true)]
    post_servers: Option<PathBuf>,
    /// Regtest only: reach every server of the list at this loopback address,
    /// without Tor.
    #[arg(long, env = "ZUNKER_POST_LOOPBACK", global = true)]
    post_loopback: Option<SocketAddr>,
}

/// The mailbox of one identity.
pub struct PostChannel {
    client: Client,
    account: Account,
}

impl PostChannel {
    /// Opens the mailbox of `identity`, with Post's state in `home`.
    pub async fn open(
        args: &PostArgs,
        identity: &Identity,
        network: Network,
        home: &Path,
    ) -> Result<Self> {
        let path = args
            .post_servers
            .as_ref()
            .context("give the Post Server List with --post-servers or ZUNKER_POST_SERVERS")?;
        let servers = load_servers(path)?;
        let transport: Box<dyn Transport> = match args.post_loopback {
            Some(_) if network != Network::Regtest => {
                bail!("--post-loopback does not use Tor, so it is for regtest wallets only")
            }
            Some(addr) => {
                let text = std::fs::read_to_string(path)?;
                Box::new(LoopbackTransport::new(
                    onions(&text)?
                        .into_iter()
                        .map(|o| (o, addr))
                        .collect::<HashMap<_, _>>(),
                )?)
            }
            None => {
                let dirs = ArtiDirs {
                    state: home.join("arti/state"),
                    cache: home.join("arti/cache"),
                };
                let socks = DEFAULT_SOCKS_PROXY.parse().expect("a constant address");
                tor_with_retries(&dirs, socks, RetryPolicy::default()).await?
            }
        };
        Self::new(transport, servers, identity, home)
    }

    /// A channel over a given transport.
    pub fn new(
        transport: impl Transport + 'static,
        servers: ServerList,
        identity: &Identity,
        home: &Path,
    ) -> Result<Self> {
        let file = StateFile::new(home.join("post-state.json"));
        let mut channel = PostChannel {
            client: Client::new(transport, servers, file)?,
            account: identity.messenger()?.account().clone(),
        };
        channel.forget_conversations()?;
        Ok(channel)
    }

    /// Cosign sends only first Envelopes, so no Conversation is ever used. A
    /// remembered one would cost a Fetch of its mailboxes on every poll.
    fn forget_conversations(&mut self) -> Result<()> {
        let ids: Vec<String> = self.client.state().conversations.keys().cloned().collect();
        for id in ids {
            self.client.forget(&id)?;
        }
        Ok(())
    }
}

impl Channel for PostChannel {
    async fn send(&mut self, to: &str, frame: &[u8]) -> Result<()> {
        let message = Message {
            payload_type: PAYLOAD_TYPE,
            ack_requested: false,
            expiry_time: hours(now_secs()) + DEFAULT_EXPIRY_HOURS,
            fast_reply: Vec::new(),
            payload: frame.to_vec(),
        };
        let conversation = self.client.deposit(to, &message).await?;
        self.client.forget(&conversation)?;
        Ok(())
    }

    async fn receive(&mut self) -> Result<Vec<Vec<u8>>> {
        let outcome = self.client.fetch(&self.account).await?;
        self.forget_conversations()?;
        if let (true, Some((_, why))) = (outcome.received.is_empty(), outcome.failed.first()) {
            bail!("fetching the mailbox failed: {why}");
        }
        Ok(outcome
            .received
            .iter()
            .filter(|r| r.message.payload_type == PAYLOAD_TYPE)
            .map(|r| r.message.payload.clone())
            .collect())
    }
}

fn load_servers(path: &Path) -> Result<ServerList> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    if format_of(&text).as_deref() == Some(SIGNED_FORMAT) {
        bail!("{} is a signed list; Cosign does not check maintainer signatures yet, so give the provisional list instead", path.display());
    }
    Ok(ServerList::from_json(&text)?)
}

fn onions(text: &str) -> Result<Vec<zunker_client::OnionAddr>> {
    let json: serde_json::Value = serde_json::from_str(text)?;
    json["servers"]
        .as_array()
        .context("the Server List has no servers")?
        .iter()
        .map(|s| {
            s["onion"]
                .as_str()
                .and_then(|o| o.parse().ok())
                .context("the Server List has a bad onion address")
        })
        .collect()
}
