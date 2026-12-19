//! The threshold wallet commands of `zcash-devtool` (merged to its main by
//! PR #283, pinned in `scripts/pins.sh`). Cosign never parses keys or PCZTs itself: devtool
//! derives, checks, signs and finalizes, and Cosign moves the files.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::frame::Network;
use crate::wire::hash;

/// Command-line arguments of mixed string types.
macro_rules! args {
    ($($a:expr),* $(,)?) => { [$(OsString::from(AsRef::<OsStr>::as_ref(&$a))),*] };
}

/// The zcash-devtool commit that Cosign is built and tested against
/// (`scripts/pins.sh`). A local requirement of this implementation: it is not
/// part of the protocol, and not part of the session ID.
pub const DEVTOOL_COMMIT: &str = "8bb1378341765f2f0c88499a0b35581f24c905c1";

/// How to run devtool for one wallet.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DevtoolConfig {
    /// The `zcash-devtool` binary.
    pub binary: PathBuf,
    /// Its SHA-256, checked before every run.
    #[serde(default)]
    pub sha256: String,
    /// This cosigner's devtool wallet directory.
    pub wallet: PathBuf,
    /// The age identity that decrypts its seed.
    pub identity: PathBuf,
    /// The lightwalletd server, `host:port`, for `propose` and `finalize`.
    pub server: Option<String>,
    /// Reach the lightwalletd server without Tor. Only when given explicitly.
    #[serde(default)]
    pub no_tor: bool,
}

/// The SHA-256 of a file, in hex.
fn sha256_of(path: &Path) -> Result<String> {
    let mut file = std::fs::File::open(path)
        .with_context(|| format!("opening the devtool binary {}", name_of(path)))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = std::io::Read::read(&mut file, &mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// The last part of a path: what may be shown without the user's directories.
fn name_of(path: &Path) -> String {
    path.file_name()
        .map_or_else(|| "?".into(), |n| n.to_string_lossy().into_owned())
}

/// Checks the devtool binary against the pin file that `scripts/build-deps.sh`
/// writes next to it, `<binary>.pin`: the pinned commit, and the binary's
/// SHA-256. Returns the hash, which is then checked before every run.
pub fn pin_devtool(binary: &Path) -> Result<String> {
    let pin = binary.with_extension("pin");
    let text = std::fs::read_to_string(&pin).with_context(|| {
        format!(
            "{} has no pin file {}; build devtool with scripts/build-deps.sh",
            name_of(binary),
            name_of(&pin)
        )
    })?;
    let value = |key: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix(' '))
            .map(str::trim)
            .with_context(|| format!("{} has no {key} line", name_of(&pin)))
    };
    let commit = value("commit")?;
    if commit != DEVTOOL_COMMIT {
        bail!("this zcash-devtool was built from {commit}, but Cosign needs {DEVTOOL_COMMIT}; run scripts/build-deps.sh");
    }
    let expected = value("sha256")?;
    let actual = sha256_of(binary)?;
    if actual != expected {
        bail!(
            "the zcash-devtool binary does not match its pin file: it changed after it was built"
        );
    }
    Ok(actual)
}

/// devtool's own ID of a policy, which `check` prints and `accept` takes:
/// BLAKE2b-256, personalization `ZcashPQMultisigP`, over the policy's `ZPQM`
/// bytes. It is not the protocol's policy hash
/// ([`crate::session::PolicyId`]), which is ZIP 48's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DevtoolId(pub [u8; 32]);

impl DevtoolId {
    /// devtool's ID of `policy`.
    pub fn of(policy: &[u8]) -> Self {
        DevtoolId(hash(b"ZcashPQMultisigP", &[policy]))
    }
}

impl std::fmt::Display for DevtoolId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl std::str::FromStr for DevtoolId {
    type Err = String;

    /// 64 hex characters; `-` and spaces between them are ignored.
    fn from_str(s: &str) -> Result<Self, String> {
        let digits: String = s.chars().filter(|c| *c != '-' && *c != ' ').collect();
        hex::decode(digits)
            .ok()
            .and_then(|b| b.try_into().ok())
            .map(DevtoolId)
            .ok_or_else(|| "expected 64 hexadecimal characters".to_owned())
    }
}

/// devtool's network byte in its `ZPQM` messages.
fn devtool_network(network: Network) -> u8 {
    match network {
        Network::Test => 1,
        Network::Regtest => 2,
    }
}

/// Whether `batch` is a devtool key batch (`ZPQM` version 1, type 2) for
/// `network` whose name is `name`.
///
/// This is a check of this implementation's devtool binding, not of the
/// protocol, which carries key batches as opaque ZIP 48 objects. devtool's
/// `accept --confirmed` confirms each cosigner by the name in its batch, and
/// Cosign confirms each by the name on its signed card, so the two must agree.
pub fn batch_is_for(batch: &[u8], network: Network, name: &str) -> bool {
    let Some(rest) = batch.strip_prefix(b"ZPQM\x01\x02") else {
        return false;
    };
    // The network, then a name: a one-byte CompactSize length and 1 to 32 bytes.
    let [net, len, rest @ ..] = rest else {
        return false;
    };
    let len = usize::from(*len);
    *net == devtool_network(network)
        && (1..=32).contains(&len)
        && rest.get(..len) == Some(name.as_bytes())
}

/// What `check` printed about a policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    /// devtool's ID of the policy.
    pub id: DevtoolId,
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
        id: DevtoolId,
        threshold: (u8, usize),
        confirmed: &[&str],
    ) -> Result<()>;
}

/// Runs the real devtool.
#[derive(Clone, Debug)]
pub struct Devtool(pub DevtoolConfig);

impl Devtool {
    /// The command, after checking that the binary is the pinned one.
    fn command(&self) -> Result<Command> {
        if self.0.sha256.is_empty() || sha256_of(&self.0.binary)? != self.0.sha256 {
            bail!("the zcash-devtool binary is not the one this wallet was set up with; refusing to run it");
        }
        let mut c = Command::new(&self.0.binary);
        c.arg("wallet").arg("-w").arg(&self.0.wallet);
        c.args(["bonsai", "multisig"]);
        Ok(c)
    }

    /// devtool's text with this machine's paths replaced by their file names.
    fn redact(&self, text: &str, args: &[OsString]) -> String {
        let mut paths: Vec<String> = [&self.0.binary, &self.0.wallet, &self.0.identity]
            .iter()
            .map(|p| p.display().to_string())
            .chain(args.iter().map(|a| a.to_string_lossy().into_owned()))
            .filter(|p| p.contains(std::path::MAIN_SEPARATOR))
            .collect();
        // Longest first, so that a directory does not cut a file inside it.
        paths.sort_by_key(|p| std::cmp::Reverse(p.len()));
        paths.iter().fold(text.to_owned(), |text, p| {
            text.replace(p.as_str(), &name_of(Path::new(p)))
        })
    }

    /// Runs a command with its output captured; returns standard output.
    fn capture(&self, args: &[OsString]) -> Result<String> {
        let out = self
            .command()?
            .args(args)
            .stdin(Stdio::null())
            .output()
            .context("running zcash-devtool")?;
        if !out.status.success() {
            bail!(
                "zcash-devtool {} failed: {}",
                args[0].to_string_lossy(),
                self.redact(String::from_utf8_lossy(&out.stderr).trim(), args)
            );
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// devtool's option for reaching lightwalletd: over its built-in Tor
    /// client, which fails if Tor cannot be reached, unless `--no-tor` was
    /// given. devtool reaches a server on localhost directly either way.
    fn connection(&self) -> &'static str {
        if self.0.no_tor {
            "--connection=direct"
        } else {
            "--connection=tor"
        }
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
            server,
            self.connection()
        ])
    }

    /// Signs `pczt`. devtool shows the payments and the fee on this terminal
    /// and asks; `yes` answers in advance.
    pub fn sign(&self, policy: &Path, pczt: &Path, out: &Path, yes: bool) -> Result<()> {
        let mut c = self.command()?;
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
            a.extend(args![
                "--broadcast",
                "-s",
                self.server()?,
                self.connection()
            ]);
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
        id: DevtoolId,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_devtool(dir: &Path, commit: &str) -> PathBuf {
        let binary = dir.join("zcash-devtool");
        std::fs::write(&binary, b"#!/bin/sh\nexit 0\n").unwrap();
        let hash = sha256_of(&binary).unwrap();
        std::fs::write(
            binary.with_extension("pin"),
            format!("commit {commit}\nsha256 {hash}\n"),
        )
        .unwrap();
        binary
    }

    #[test]
    fn only_the_pinned_devtool_binary_runs() {
        let dir = tempfile::TempDir::new().unwrap();
        let binary = fake_devtool(dir.path(), DEVTOOL_COMMIT);
        let sha256 = pin_devtool(&binary).unwrap();
        assert_eq!(sha256, sha256_of(&binary).unwrap());

        // Another commit, a changed binary, and no pin file are refused.
        let other = tempfile::TempDir::new().unwrap();
        let wrong = fake_devtool(other.path(), &"0".repeat(40));
        assert!(pin_devtool(&wrong)
            .unwrap_err()
            .to_string()
            .contains("built from"));
        std::fs::write(&binary, b"#!/bin/sh\nexit 1\n").unwrap();
        assert!(pin_devtool(&binary)
            .unwrap_err()
            .to_string()
            .contains("does not match"));
        std::fs::remove_file(binary.with_extension("pin")).unwrap();
        assert!(pin_devtool(&binary)
            .unwrap_err()
            .to_string()
            .contains("no pin file"));

        // A wallet set up with one binary does not run another.
        let devtool = Devtool(DevtoolConfig {
            binary: binary.clone(),
            sha256,
            ..DevtoolConfig::default()
        });
        let err = devtool.address(Path::new("p"), 0).unwrap_err().to_string();
        assert!(
            err.contains("not the one this wallet was set up with"),
            "{err}"
        );
        let unpinned = Devtool(DevtoolConfig {
            binary,
            ..DevtoolConfig::default()
        });
        assert!(unpinned.address(Path::new("p"), 0).is_err());
    }

    #[test]
    fn devtool_errors_show_file_names_not_paths() {
        let devtool = Devtool(DevtoolConfig {
            binary: "/home/alice/deps/bin/zcash-devtool".into(),
            wallet: "/home/alice/wallets/treasury".into(),
            identity: "/home/alice/keys/age.txt".into(),
            ..DevtoolConfig::default()
        });
        let args = args![
            "check",
            "/home/alice/.zunker-cosign/wallets/T/unacknowledged.policy"
        ];
        let text = "cannot read /home/alice/.zunker-cosign/wallets/T/unacknowledged.policy \
                    with /home/alice/keys/age.txt in /home/alice/wallets/treasury";
        let shown = devtool.redact(text, &args);
        assert!(!shown.contains("/home/alice"), "{shown}");
        assert!(shown.contains("unacknowledged.policy") && shown.contains("age.txt"));
    }
}
