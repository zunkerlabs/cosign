//! What Cosign keeps on disk, all owner-only:
//!
//! ```text
//! <home>/identity.json            the identity (secret)
//! <home>/post-state.json          Post cursors and replay protection
//! <home>/arti/                    Tor state
//! <home>/inbox/                   frames fetched but not yet processed
//! <home>/wallets/<name>/session.json
//! <home>/wallets/<name>/...       the files given to and made by devtool
//! ```

use std::fs::{self, File, TryLockError};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use zunker_client::signed_list::write_atomic;

use crate::identity::{valid_name, Identity};
use crate::session::Session;

/// Frames kept for wallets that do not exist here yet.
const MAX_HELD: usize = 512;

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

    /// Saves a session.
    pub fn save(&self, session: &Session) -> Result<()> {
        let path = self.wallet_dir(&session.terms.name)?.join("session.json");
        let text = serde_json::to_string(session)?;
        write_atomic(&path, &text, true).map_err(|e| anyhow::anyhow!("{e}"))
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

    /// Drops the newest frames over the limit. Frames stay in the inbox only if
    /// no wallet here claims them, and a stranger who knows the mailbox address
    /// can send such frames.
    pub fn trim_inbox(&self) -> Result<usize> {
        let files = self.inbox()?;
        for f in files.iter().skip(MAX_HELD) {
            fs::remove_file(f)?;
        }
        Ok(files.len().min(MAX_HELD))
    }
}
