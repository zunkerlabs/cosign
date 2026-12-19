//! The steps that the commands run: fetch, take the next setup step that is
//! possible, send. SPEC.md sections 7 and 8.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use zunker_client::client::now_secs;

use crate::channel::Channel;
use crate::encryption::{decrypt, encrypt};
use crate::frame::Frame;
use crate::identity::Identity;
use crate::message::{Kind, ProposalId, RefuseReason, Status};
use crate::multisig::{Devtool, DevtoolId, Multisig};
use crate::session::{NotUsable, Phase, PolicyId, Session};
use crate::store::{write_private, Held, Home};

/// One wallet, with everything needed to work on it.
pub struct Wallet<'a> {
    /// The home directory.
    pub home: &'a Home,
    /// This cosigner's identity.
    pub identity: &'a Identity,
    /// The wallet's state. [`Wallet::save`] stores it.
    pub session: Session,
}

/// What one round did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Round {
    /// Frames for other wallets: kept, or dropped.
    pub held: Held,
    /// Frames that could not be deposited; they are sent again next time.
    pub unsent: usize,
}

/// One of the session's checks that a policy may be used for something.
type Gate = fn(&Session) -> Result<(&[u8], PolicyId), NotUsable>;

impl Wallet<'_> {
    /// Saves the session.
    pub fn save(&self) -> Result<()> {
        self.home.save(&self.session)
    }

    /// A file in the wallet's directory.
    pub fn file(&self, name: &str) -> Result<PathBuf> {
        Ok(self.home.wallet_dir(&self.session.terms.name)?.join(name))
    }

    /// The verified policy as a file for devtool, if `gate` allows its use.
    /// It is written again each time, from the state that was just checked.
    fn policy_file(&self, gate: Gate) -> Result<PathBuf> {
        let (policy, _) = gate(&self.session)?;
        let path = self.file("policy.zpqm")?;
        write_private(&path, policy)?;
        Ok(path)
    }

    /// The policy file, to propose: every cosigner said Ready over the same
    /// acknowledgements ([`Session::usable_policy`]).
    pub fn usable_policy_file(&self) -> Result<PathBuf> {
        self.policy_file(Session::usable_policy)
    }

    /// The policy file, to show an address: also no cosigner was caught or
    /// refused ([`Session::address_policy`]).
    pub fn address_policy_file(&self) -> Result<PathBuf> {
        self.policy_file(Session::address_policy)
    }

    /// Deposits every frame that was not delivered yet, each encrypted to its
    /// recipient with a fresh encapsulation. Stops at the first failure, so
    /// that the order of messages is kept; returns how many are left.
    pub async fn flush(&mut self, channel: &mut impl Channel) -> Result<usize> {
        // On disk first: a frame that was sent must never be signed anew with
        // the same sequence number.
        self.save()?;
        for i in 0..self.session.outbox.len() {
            let item = &self.session.outbox[i];
            if item.delivered {
                continue;
            }
            let card = self
                .session
                .terms
                .card(&item.to)
                .context("the outbox names no cosigner")?;
            let sealed = match encrypt(card, &item.frame.0) {
                Ok(sealed) => sealed,
                Err(e) => {
                    // Keep which frames went out, so that none is sent twice.
                    self.save()?;
                    return Err(e.into());
                }
            };
            if let Err(e) = channel.send(card.mailbox(), &sealed).await {
                eprintln!("Sending to {} failed, will try again: {e:#}", card.name());
                self.save()?;
                return Ok(self.session.outbox.iter().filter(|o| !o.delivered).count());
            }
            self.session.outbox[i].delivered = true;
        }
        self.save()?;
        Ok(0)
    }

    /// Fetches the mailbox, decrypts what arrived, and takes in every frame
    /// for this wallet. Frames for other wallets are held only if a known
    /// cosigner signed them.
    pub async fn receive(&mut self, channel: &mut impl Channel) -> Result<Held> {
        match channel.receive().await {
            Ok(sealed) => {
                let mut frames = Vec::with_capacity(sealed.len());
                for bytes in &sealed {
                    match decrypt(self.identity, self.session.terms.network, bytes) {
                        Ok(frame) => frames.push(frame),
                        Err(reject) => {
                            eprintln!("Rejected a message: {reject}");
                            self.session.note_rejection(reject.to_string());
                        }
                    }
                }
                self.home.journal(&frames)?;
            }
            Err(e) => eprintln!("Receiving failed, will try again: {e:#}"),
        }
        let mine = self.session.terms.id();
        let mut done = Vec::new();
        for path in self.home.inbox()? {
            let bytes = fs::read(&path)?;
            match Frame::parse(&bytes) {
                // For a wallet that is not set up here yet, or is not open now.
                Some(f) if f.header.session != mine => continue,
                _ => {
                    if let Err(reject) = self.session.ingest(&bytes) {
                        eprintln!("Rejected a message: {reject}");
                    }
                    done.push(path);
                }
            }
        }
        self.save()?;
        for path in done {
            fs::remove_file(path)?;
        }
        let known = self.home.known_cards()?;
        self.home.keep_held(&known)
    }

    /// Takes every setup step that is possible now.
    pub fn advance(&mut self, multisig: &impl Multisig) -> Result<()> {
        if self.session.refused().is_none() && !self.session.has_own_batch() {
            self.issue_batch(multisig)?;
        }
        if self.session.phase() == Phase::Policy && self.session.policy().is_none() {
            self.verify_policy(multisig)?;
        }
        if self.session.policy().is_some()
            && self.session.refused().is_none()
            && !self.session.has_acknowledged()
        {
            self.acknowledge(multisig)?;
        }
        if self.session.phase() == Phase::Recording {
            self.record(multisig)?;
        }
        self.session.announce(self.identity, now_secs())?;
        self.session.prune_outbox();
        self.save()
    }

    /// One round: receive, advance, send.
    pub async fn round(
        &mut self,
        channel: &mut impl Channel,
        multisig: &impl Multisig,
    ) -> Result<Round> {
        let held = self.receive(channel).await?;
        self.advance(multisig)?;
        let unsent = self.flush(channel).await?;
        Ok(Round { held, unsent })
    }

    /// Step 1: this cosigner's key batch, to everyone.
    fn issue_batch(&mut self, multisig: &impl Multisig) -> Result<()> {
        let path = self.file("own.batch")?;
        // After a crash the file can exist already. Each run of `key-batch`
        // uses up a multisig account, so take that batch.
        if !path.exists() {
            let name = self.identity.card().name();
            multisig.key_batch(name, self.session.terms.keys, &path)?;
        }
        let batch = fs::read(&path)?;
        if !self.session.set_own_batch(batch.clone()) {
            bail!("zcash-devtool made a key batch for another network or name than the wallet's; check --network and the identity name");
        }
        self.session
            .broadcast(self.identity, Kind::KeyBatch, now_secs(), &batch)?;
        Ok(())
    }

    /// Makes the policy from the batches that each cosigner sent here directly.
    /// The roster fixes their order and the name, so every honest cosigner gets
    /// the same bytes.
    fn build_policy(&self, multisig: &impl Multisig) -> Result<Vec<u8>> {
        let batches = self
            .session
            .all_batches()
            .context("key batches are missing")?;
        let mut files = Vec::new();
        for (who, batch) in batches {
            let path = self.file(&format!("received-{}.batch", who.file_id()))?;
            write_private(&path, batch)?;
            files.push(path);
        }
        let out = self.file("rebuilt.policy")?;
        remove(&out)?;
        let terms = &self.session.terms;
        multisig.create(&terms.name, terms.required, &files, &out)?;
        Ok(fs::read(&out)?)
    }

    /// Step 2: the coordinator sends the policy it made; everyone else compares
    /// the coordinator's with the one they made.
    fn verify_policy(&mut self, multisig: &impl Multisig) -> Result<()> {
        if !self.session.is_coordinator() && self.session.proposed().is_none() {
            return Ok(());
        }
        // Unlike an error of the network or the disk, batches that make no
        // policy (a repeated key, for example) will not get better.
        let rebuilt = match self.build_policy(multisig) {
            Ok(policy) => policy,
            Err(e) => {
                let detail = format!("{e:#}");
                self.session
                    .refuse(RefuseReason::BatchesUnusable, None, Vec::new(), detail);
                return Ok(());
            }
        };
        if self.session.adopt_policy(rebuilt.clone()) && self.session.is_coordinator() {
            self.session
                .broadcast(self.identity, Kind::PolicyProposal, now_secs(), &rebuilt)?;
        }
        Ok(())
    }

    /// Step 3: devtool derives this cosigner's keys and finds them in the
    /// policy; then this cosigner signs the policy hash.
    fn acknowledge(&mut self, multisig: &impl Multisig) -> Result<()> {
        let path = self.file("unacknowledged.policy")?;
        let policy = self.session.policy().context("no policy")?;
        write_private(&path, policy)?;
        // devtool reports its own ID of the policy, not the protocol's hash.
        let id = DevtoolId::of(policy);
        let checked = match multisig.check(&path) {
            Ok(checked) => checked,
            Err(e) => {
                let detail = format!("{e:#}");
                self.session
                    .refuse(RefuseReason::OwnKeysMissing, None, Vec::new(), detail);
                return Ok(());
            }
        };
        let terms = &self.session.terms;
        if (checked.id, checked.required, checked.cosigners)
            != (id, usize::from(terms.required), terms.roster.len())
        {
            self.session.refuse(
                RefuseReason::DevtoolDisagrees,
                None,
                Vec::new(),
                String::new(),
            );
            return Ok(());
        }
        if let Some(ack) = self.session.acknowledge(self.identity)? {
            self.session
                .broadcast(self.identity, Kind::PolicyAck, now_secs(), &ack.encode())?;
        }
        Ok(())
    }

    /// Step 4: with every acknowledgement here, devtool records the policy,
    /// and this cosigner sends its Ready statement.
    fn record(&mut self, multisig: &impl Multisig) -> Result<()> {
        if !self.session.is_recorded() {
            self.accept(multisig)?;
        }
        if let Some(ready) = self.session.make_ready(self.identity)? {
            self.session
                .broadcast(self.identity, Kind::Ready, now_secs(), &ready.encode())?;
        }
        Ok(())
    }

    fn accept(&mut self, multisig: &impl Multisig) -> Result<()> {
        let (policy, _) = self.session.acknowledged_policy()?;
        let id = DevtoolId::of(policy);
        let path = self.file("acknowledged.policy")?;
        write_private(&path, policy)?;
        let terms = &self.session.terms;
        // devtool asks its user to confirm each other cosigner's batch over an
        // authenticated channel. This channel is that: each batch came in
        // frames signed by the identity whose fingerprint the user compared.
        let confirmed: Vec<&str> = terms
            .roster
            .iter()
            .filter(|c| c.fingerprint() != self.session.me)
            .map(|c| c.name())
            .collect();
        multisig.accept(&path, id, (terms.required, terms.roster.len()), &confirmed)?;
        self.session.set_recorded();
        Ok(())
    }

    fn report(&mut self, status: Status) -> Result<()> {
        self.session
            .broadcast(self.identity, Kind::Status, now_secs(), &status.encode())?;
        self.session.add_own_status(status);
        Ok(())
    }

    // ---- Spending --------------------------------------------------------

    /// Proposes to spend the coins of the address at `index` to `to`. Returns
    /// the proposal and what devtool printed.
    pub fn propose(
        &mut self,
        devtool: &Devtool,
        index: u32,
        to: &str,
    ) -> Result<(ProposalId, String)> {
        let policy = self.usable_policy_file()?;
        let out = self.file("proposal.tmp.pczt")?;
        remove(&out)?;
        let shown = devtool.propose(&policy, index, to, &out)?;
        let pczt = fs::read(&out)?;
        fs::remove_file(&out)?;
        let now = now_secs();
        let id = self.session.add_own_proposal(now, pczt.clone())?;
        self.session
            .broadcast(self.identity, Kind::PcztProposal, now, &pczt)?;
        self.save()?;
        Ok((id, shown))
    }

    /// Signs a proposal, after devtool showed the payments and the user agreed
    /// (or `yes`). Returns `false` if this cosigner had signed it before.
    pub fn sign(&mut self, devtool: &Devtool, id: ProposalId, yes: bool) -> Result<bool> {
        let policy = self.policy_file(Session::signing_policy)?;
        if self.session.copy_of(id, &self.session.me).is_some() {
            return Ok(false);
        }
        let input = self.proposal_file(id)?;
        let out = self.file("signed.tmp.pczt")?;
        remove(&out)?;
        devtool.sign(&policy, &input, &out, yes)?;
        let pczt = fs::read(&out)?;
        fs::remove_file(&out)?;
        self.session.add_own_copy(id, pczt.clone())?;
        self.session
            .broadcast_copy(self.identity, now_secs(), id, &pczt)?;
        self.save()?;
        Ok(true)
    }

    /// Makes the transaction of a proposal from the copies of `signers`, or of
    /// the first k cosigners that signed. The proposal itself is merged too, so
    /// a copy of some other PCZT cannot replace it. Returns the transaction ID
    /// and file.
    pub fn finalize(
        &mut self,
        devtool: &Devtool,
        id: ProposalId,
        signers: &[String],
        broadcast: bool,
    ) -> Result<(String, PathBuf)> {
        self.session.signing_policy()?;
        let required = usize::from(self.session.terms.required);
        let mut files = vec![self.proposal_file(id)?];
        for copy in self.session.copies(id) {
            let name = self.session.name_of(&copy.from);
            let wanted = signers.is_empty() || signers.contains(&name);
            if !wanted || files.len() > required {
                continue;
            }
            let path = self.file(&format!("{}.{}.pczt", id.file_id(), copy.from.file_id()))?;
            write_private(&path, &copy.pczt.0)?;
            files.push(path);
        }
        if files.len() <= required {
            bail!(
                "the proposal has {} of {required} signatures",
                files.len() - 1
            );
        }
        let out = self.file(&format!("{}.tx", id.file_id()))?;
        remove(&out)?;
        let txid = devtool
            .finalize(&files, &out, broadcast)
            .context("a cosigner's copy may be bad; choose others with --signer")?;
        if broadcast {
            self.report(Status::broadcast(id, hex::decode(&txid)?))?;
            self.session.prune_outbox();
        }
        self.save()?;
        Ok((txid, out))
    }

    fn proposal_file(&self, id: ProposalId) -> Result<PathBuf> {
        let proposal = self
            .session
            .proposal(id)
            .context("there is no such proposal here")?;
        let path = self.file(&format!("{}.pczt", id.file_id()))?;
        write_private(&path, &proposal.pczt.0)?;
        Ok(path)
    }

    /// The proposal that `given` names by a prefix of its ID, or the newest one.
    pub fn find_proposal(&self, given: Option<&str>) -> Result<ProposalId> {
        let all = self.session.proposals();
        let Some(prefix) = given else {
            return match all {
                [] => bail!("there is no proposal yet"),
                [only] => Ok(only.id),
                _ => {
                    bail!("there are several proposals; choose one with --proposal (see `status`)")
                }
            };
        };
        let mut found = all.iter().filter(|p| p.id.to_string().starts_with(prefix));
        match (found.next(), found.next()) {
            (Some(one), None) => Ok(one.id),
            (None, _) => bail!("no proposal has an ID that starts with {prefix}"),
            _ => bail!("several proposals have an ID that starts with {prefix}"),
        }
    }
}

fn remove(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

/// The policy ID for display: the words "none yet" before there is one.
pub fn show_policy(id: Option<PolicyId>) -> String {
    id.map_or_else(|| "none yet".to_owned(), |id| id.to_string())
}
