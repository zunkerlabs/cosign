//! What Cosign keeps on disk, all owner-only:
//!
//! ```text
//! <home>/identity.json            the identity (secret)
//! <home>/post-state.json          Post cursors and replay protection
//! <home>/arti/                    Tor state
//! <home>/inbox/                   frames fetched but not yet processed, and
//!                                 frames held for a wallet not open or not joined
//! <home>/expected.json            cards expected in wallets not joined yet
//! <home>/wallets/<name>/session.json
//! <home>/wallets/<name>/...       the files given to and made by devtool
//! ```

use std::fs::{self, File, TryLockError};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use zunker_client::signed_list::write_atomic;

use crate::frame::Frame;
use crate::identity::{valid_name, Card, Fingerprint, Identity};
use crate::session::{Session, SessionId};

/// Frames held from one sender, for wallets that are not open.
pub const MAX_HELD_PER_SENDER: usize = 64;
/// Frames held for one session that is not open.
pub const MAX_HELD_PER_SESSION: usize = 256;
/// The largest `session.json`. Its parts are capped well below this
/// ([`crate::session::MAX_STORED_BYTES`]); this is the last stop.
pub const MAX_SESSION_JSON: usize = 96 * 1024 * 1024;

/// What sorting the held frames did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Held {
    /// Frames kept: signed by a known cosigner, within the quotas.
    pub kept: usize,
    /// Frames dropped: from a sender this home does not know, or forged.
    pub unknown: usize,
    /// Frames dropped: a known sender or a session over its quota.
    pub over_quota: usize,
}

#[derive(serde::Serialize, serde::Deserialize, Default)]
struct Expected {
    /// Wallet name to the cards of its cosigners, as JSON card files.
    wallets: std::collections::BTreeMap<String, Vec<Card>>,
}

/// A cosigner's home directory. While it is open, no other process can open it.
pub struct Home {
    dir: PathBuf,
    _lock: File,
}

/// Creates `dir` and its parents, readable only by the owner.
fn private_dir(dir: &Path) -> Result<()> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(dir)
        .with_context(|| format!("creating {}", dir.display()))
}

/// Writes a file that only the owner can read, replacing it as a whole.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = zunker_client::state::private_file(&tmp)
        .with_context(|| format!("creating {}", tmp.display()))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    fs::rename(&tmp, path).with_context(|| format!("writing {}", path.display()))
}

impl Home {
    /// Opens or creates a home directory and locks it.
    pub fn open(dir: &Path) -> Result<Self> {
        private_dir(dir)?;
        let lock = File::create(dir.join("lock"))?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => bail!(
                "another zunker-cosign is using {}; wait for it or stop it",
                dir.display()
            ),
            Err(TryLockError::Error(e)) => return Err(e.into()),
        }
        Ok(Home {
            dir: dir.to_owned(),
            _lock: lock,
        })
    }

    /// The path of a file in the home directory.
    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// Creates the identity. Fails if there is one: it is never replaced.
    pub fn create_identity(&self, name: &str) -> Result<Identity> {
        let path = self.path("identity.json");
        if path.exists() {
            bail!("{} already holds an identity", self.dir.display());
        }
        let identity = Identity::generate(name)?;
        write_private(&path, identity.to_json().as_bytes())?;
        Ok(identity)
    }

    /// Reads the identity.
    pub fn identity(&self) -> Result<Identity> {
        let path = self.path("identity.json");
        zunker_client::state::ensure_owner_only(&path)?;
        let text = zeroize::Zeroizing::new(fs::read_to_string(&path).with_context(|| {
            format!(
                "reading {}; create an identity with `zunker-cosign identity --name <NAME>`",
                path.display()
            )
        })?);
        Ok(Identity::from_json(&text)?)
    }

    /// The directory of a wallet.
    pub fn wallet_dir(&self, name: &str) -> Result<PathBuf> {
        if !valid_name(name) {
            bail!("{name:?} is not a wallet name");
        }
        Ok(self.dir.join("wallets").join(name))
    }

    /// Stores a new session. Fails if the wallet exists.
    pub fn create_session(&self, session: &Session) -> Result<()> {
        let dir = self.wallet_dir(&session.terms.name)?;
        if dir.join("session.json").exists() {
            bail!(
                "the wallet {:?} exists already; continue its setup with `status --wait-ready`",
                session.terms.name
            );
        }
        private_dir(&dir)?;
        self.save(session)
    }

    /// Saves a session. Refuses a state over [`MAX_SESSION_JSON`].
    pub fn save(&self, session: &Session) -> Result<()> {
        let path = self.wallet_dir(&session.terms.name)?.join("session.json");
        let text = serde_json::to_string(session)?;
        if text.len() > MAX_SESSION_JSON {
            bail!(
                "the state of wallet {:?} would have {} bytes, more than the limit of {MAX_SESSION_JSON}; it was not saved",
                session.terms.name,
                text.len()
            );
        }
        write_atomic(&path, &text, true).map_err(|e| anyhow::anyhow!("{e}"))
    }

    /// Every wallet set up in this home, by name.
    pub fn wallets(&self) -> Result<Vec<String>> {
        let dir = self.path("wallets");
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            if entry.path().join("session.json").exists() {
                names.push(entry.file_name().to_string_lossy().into_owned());
            }
        }
        names.sort();
        Ok(names)
    }

    fn expected(&self) -> Result<Expected> {
        let path = self.path("expected.json");
        if !path.exists() {
            return Ok(Expected::default());
        }
        Ok(serde_json::from_str(&fs::read_to_string(path)?)?)
    }

    /// Records the cards of a wallet that this cosigner will join, so that
    /// their messages are held until then. Each card's fingerprint was compared.
    pub fn expect(&self, wallet: &str, cards: Vec<Card>) -> Result<()> {
        if !valid_name(wallet) {
            bail!("{wallet:?} is not a wallet name");
        }
        let mut expected = self.expected()?;
        expected.wallets.insert(wallet.to_owned(), cards);
        write_private(
            &self.path("expected.json"),
            &serde_json::to_vec_pretty(&expected)?,
        )
    }

    /// Forgets the expected cards of a wallet, once it is joined.
    pub fn joined(&self, wallet: &str) -> Result<()> {
        let mut expected = self.expected()?;
        if expected.wallets.remove(wallet).is_some() {
            write_private(
                &self.path("expected.json"),
                &serde_json::to_vec_pretty(&expected)?,
            )?;
        }
        Ok(())
    }

    /// The cards this home knows: of every wallet here, and expected ones.
    pub fn known_cards(&self) -> Result<Vec<Card>> {
        let mut cards: Vec<Card> = self.expected()?.wallets.into_values().flatten().collect();
        for name in self.wallets()? {
            cards.extend(self.load(&name)?.terms.roster);
        }
        Ok(cards)
    }

    /// Loads a session.
    pub fn load(&self, name: &str) -> Result<Session> {
        let path = self.wallet_dir(name)?.join("session.json");
        let text = fs::read_to_string(&path)
            .with_context(|| format!("there is no wallet {name:?} here"))?;
        serde_json::from_str(&text).with_context(|| format!("reading {}", path.display()))
    }

    /// Puts fetched frames in the inbox, in order. They are on disk before
    /// anything else happens, because the mailbox cursor has already moved.
    pub fn journal(&self, frames: &[Vec<u8>]) -> Result<()> {
        if frames.is_empty() {
            return Ok(());
        }
        let dir = self.path("inbox");
        private_dir(&dir)?;
        let next = self
            .inbox()?
            .last()
            .and_then(|p| p.file_stem()?.to_str()?.parse::<u64>().ok())
            .map_or(0, |n| n + 1);
        for (n, frame) in (next..).zip(frames) {
            write_private(&dir.join(format!("{n:020}.frame")), frame)?;
        }
        Ok(())
    }

    /// The frames in the inbox, oldest first.
    pub fn inbox(&self) -> Result<Vec<PathBuf>> {
        let dir = self.path("inbox");
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut files: Vec<PathBuf> = fs::read_dir(dir)?
            .map(|e| e.map(|e| e.path()))
            .collect::<std::io::Result<_>>()?;
        files.retain(|p| p.extension().is_some_and(|e| e == "frame"));
        files.sort();
        Ok(files)
    }

    /// Sorts the frames left in the inbox, which no open wallet took. A frame
    /// is kept only if a cosigner whose card this home knows signed it, and
    /// only within [`MAX_HELD_PER_SENDER`] and [`MAX_HELD_PER_SESSION`]; the
    /// oldest stay. Anyone who knows the mailbox address can send frames, so
    /// all others are deleted at once, and they never take the place of a
    /// known cosigner's.
    pub fn keep_held(&self, known: &[Card]) -> Result<Held> {
        let cards: std::collections::BTreeMap<Fingerprint, &Card> =
            known.iter().map(|c| (c.fingerprint(), c)).collect();
        let mut per_sender = std::collections::BTreeMap::<Fingerprint, usize>::new();
        let mut per_session = std::collections::BTreeMap::<SessionId, usize>::new();
        let mut held = Held::default();
        for path in self.inbox()? {
            let bytes = fs::read(&path)?;
            let signed_by = Frame::parse(&bytes).and_then(|f| {
                let card = cards.get(&f.header.sender)?;
                f.verify(card)
                    .then_some((f.header.sender, f.header.session))
            });
            let Some((sender, session)) = signed_by else {
                held.unknown += 1;
                fs::remove_file(path)?;
                continue;
            };
            let (s, w) = (
                per_sender.entry(sender).or_default(),
                per_session.entry(session).or_default(),
            );
            if *s >= MAX_HELD_PER_SENDER || *w >= MAX_HELD_PER_SESSION {
                held.over_quota += 1;
                fs::remove_file(path)?;
                continue;
            }
            *s += 1;
            *w += 1;
            held.kept += 1;
        }
        Ok(held)
    }
}
