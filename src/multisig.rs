//! The threshold wallet commands of `zcash-devtool` (PR #283, pinned in
//! `scripts/pins.sh`). Cosign never parses keys or PCZTs itself: devtool
//! derives, checks, signs and finalizes, and Cosign moves the files.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::session::PolicyId;

/// Command-line arguments of mixed string types.
macro_rules! args {
    ($($a:expr),* $(,)?) => { [$(OsString::from(AsRef::<OsStr>::as_ref(&$a))),*] };
}

/// How to run devtool for one wallet.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DevtoolConfig {
    /// The `zcash-devtool` binary.
    pub binary: PathBuf,
    /// This cosigner's devtool wallet directory.
    pub wallet: PathBuf,
    /// The age identity that decrypts its seed.
    pub identity: PathBuf,
    /// The lightwalletd server, `host:port`, for `propose` and `finalize`.
    pub server: Option<String>,
}

/// What `check` printed about a policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    /// The policy ID.
    pub id: PolicyId,
    /// Signatures required.
    pub required: usize,
    /// The number of cosigners.
    pub cosigners: usize,
}

/// The setup steps that Cosign needs from a threshold wallet. The tests replace
/// devtool with a small model of it.
pub trait Multisig {
    /// Derives `keys` keys of a new multisig account and writes the batch to `out`.
    fn key_batch(&self, name: &str, keys: u32, out: &Path) -> Result<()>;
    /// Makes the policy from `batches`, in this order.
    fn create(&self, name: &str, required: u8, batches: &[PathBuf], out: &Path) -> Result<()>;
    /// Derives this wallet's keys from its seed and compares them with the policy.
    fn check(&self, policy: &Path) -> Result<Checked>;
    /// Checks again and records the policy.
    fn accept(
        &self,
        policy: &Path,
        id: PolicyId,
        threshold: (u8, usize),
        confirmed: &[&str],
    ) -> Result<()>;
}

/// Runs the real devtool.
#[derive(Clone, Debug)]
pub struct Devtool(pub DevtoolConfig);

impl Devtool {
    fn command(&self) -> Command {
        let mut c = Command::new(&self.0.binary);
        c.arg("wallet").arg("-w").arg(&self.0.wallet);
        c.args(["bonsai", "multisig"]);
        c
    }

    /// Runs a command with its output captured; returns standard output.
    fn capture(&self, args: &[OsString]) -> Result<String> {
        let out = self
            .command()
            .args(args)
            .stdin(Stdio::null())
            .output()
            .with_context(|| format!("running {}", self.0.binary.display()))?;
        if !out.status.success() {
            bail!(
                "zcash-devtool {} failed: {}",
                args[0].to_string_lossy(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn server(&self) -> Result<&str> {
        self.0.server.as_deref().context(
            "this wallet has no lightwalletd server; give --server to `init` or `join`, or set it with `status --server`",
        )
    }

    /// Shows the address at `index`, and records that it was shown. The caller
    /// has the user's word that the policy is backed up.
    pub fn address(&self, policy: &Path, index: u32) -> Result<String> {
        self.capture(&args![
            "address",
            policy,
            "--index",
            index.to_string(),
            "--policy-backed-up"
        ])
    }

    /// Makes a PCZT that spends every coin of the address at `index` to `to`.
    /// Returns what devtool printed.
    pub fn propose(&self, policy: &Path, index: u32, to: &str, out: &Path) -> Result<String> {
        let server = self.server()?;
        self.capture(&args![
            "propose",
            policy,
            "--index",
            index.to_string(),
            format!("--address={to}"),
            "--out",
            out,
            "-s",
            server
        ])
    }

    /// Signs `pczt`. devtool shows the payments and the fee on this terminal
    /// and asks; `yes` answers in advance.
    pub fn sign(&self, policy: &Path, pczt: &Path, out: &Path, yes: bool) -> Result<()> {
        let mut c = self.command();
        c.arg("sign").arg("-i").arg(&self.0.identity);
        c.arg(policy).arg(pczt).arg("--out").arg(out);
        if yes {
            c.arg("--yes");
        }
        if !c.status().context("running zcash-devtool")?.success() || !out.exists() {
            bail!("zcash-devtool did not sign");
        }
        Ok(())
    }

    /// Merges signed copies into the transaction, and submits it if `broadcast`.
    /// Returns the transaction ID.
    pub fn finalize(&self, copies: &[PathBuf], out: &Path, broadcast: bool) -> Result<String> {
        let mut a = args!["finalize"].to_vec();
        a.extend(copies.iter().map(OsString::from));
        a.extend(args!["--output", out]);
        if broadcast {
            a.extend(args!["--broadcast", "-s", self.server()?]);
        }
        let shown = self.capture(&a)?;
        let txid = field(&shown, "Transaction ID: ")?;
        if hex::decode(txid).map(|t| t.len()) != Ok(32) {
            bail!("zcash-devtool printed no transaction ID");
        }
        Ok(txid.to_owned())
    }
}

fn field<'a>(shown: &'a str, label: &str) -> Result<&'a str> {
    shown
        .lines()
        .find_map(|l| l.strip_prefix(label))
        .map(str::trim)
        .with_context(|| format!("zcash-devtool printed no {label:?}"))
}

impl Multisig for Devtool {
    fn key_batch(&self, name: &str, keys: u32, out: &Path) -> Result<()> {
        self.capture(&args![
            "key-batch",
            "-i",
            self.0.identity,
            format!("--name={name}"),
            "--count",
            keys.to_string(),
            "--format",
            "binary",
            "--out",
            out
        ])
        .map(drop)
    }

    fn create(&self, name: &str, required: u8, batches: &[PathBuf], out: &Path) -> Result<()> {
        let mut a = args![
            "create",
            format!("--name={name}"),
            "--required",
            required.to_string(),
            "--format",
            "binary",
            "--out",
            out
        ]
        .to_vec();
        a.extend(batches.iter().map(OsString::from));
        self.capture(&a).map(drop)
    }

    fn check(&self, policy: &Path) -> Result<Checked> {
        let shown = self.capture(&args!["check", "-i", self.0.identity, policy])?;
        let (k, n) = field(&shown, "Signatures required: ")?
            .split_once(" of ")
            .context("zcash-devtool printed no threshold")?;
        Ok(Checked {
            id: field(&shown, "Policy ID: ")?
                .parse()
                .map_err(anyhow::Error::msg)?,
            required: k.parse()?,
            cosigners: n.parse()?,
        })
    }

    fn accept(
        &self,
        policy: &Path,
        id: PolicyId,
        (k, n): (u8, usize),
        confirmed: &[&str],
    ) -> Result<()> {
        let mut a = args![
            "accept",
            "-i",
            self.0.identity,
            policy,
            "--policy-id",
            id.to_string(),
            "--threshold",
            format!("{k}-of-{n}")
        ]
        .to_vec();
        a.extend(confirmed.iter().map(|c| format!("--confirmed={c}").into()));
        self.capture(&a).map(drop)
    }
}
