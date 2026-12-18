# What should move upstream, and what stays here

Notes from building milestone 1 against devtool PR #283 at `23870ea`, librustzcash at
`ce4f4a9` and ZIP 48 Revision 1 at `72ebb6c`. Nothing has been posted anywhere.

## ZIP 48 text

1. **Specify the policy encoding and hash** (already open as zcash/zips#1578). Everything
   here hangs on one 32-byte value. Cosign uses devtool's provisional `ZPQM` hash, and will
   break when it changes.
2. **Fix the order of cosigners.** The ZIP lets the policy have any order. Cosign sorts by
   identity fingerprint, so that every cosigner can build the policy alone and compare
   bytes. If the ZIP sorted by (seed fingerprint, account), any wallet could do that.
3. **Say that each wallet should build the policy from the batches it authenticated.** That
   is a stronger and simpler check than inspecting the coordinator's copy.
4. **Describe the acknowledgement as an option.** The ZIP says that cosigners SHOULD compare
   the policy over a separate channel. Signed acknowledgements from all n, over the policy
   hash, do this without people. The PR removed an earlier version because it was signed
   with keys of the policy, which the coordinator chooses. Keys that were authenticated
   *outside* the policy do not have that problem.

The transport, the identities and the framing do not belong in ZIP 48.

## devtool

1. **Machine-readable output.** Cosign reads `Policy ID: `, `Signatures required: ` and
   `Transaction ID: ` from text meant for people. A `--json` option would fix that.
2. **`accept --confirmed` for a channel.** Cosign truthfully confirms all the others, but the
   option is worded for people on a call. `--confirmed-digest NAME=DIGEST` would let devtool
   check the digests itself.
3. **Verify one signed copy.** `finalize` says only that the merge failed. A command that
   checks the signatures in a single copy would let a receiver reject a bad one on arrival,
   and name its sender.
4. **Adding keys to a policy.** It needs a second round of KeyBatch and PolicyAck in this
   protocol, in version 2.

## librustzcash

1. **The policy and key batch types** (zcash/librustzcash#3657, #3667). With them Cosign
   could link the library, and not run a binary and pass files.
2. **PCZT signature status** (zcash/librustzcash#3660), for devtool's item 3.
3. **Tracking threshold coins** (zcash/librustzcash#3662), so that a proposal can choose an
   amount and pay change.

## Zunker Post

1. **Post-quantum key agreement** (zunkerlabs/post#30). The largest gap here: signatures are
   hybrid, but encryption is classical. It belongs in Post, not in a second layer of
   encryption in Cosign.
2. **A registry of payload types.** Cosign uses `0x5A43` without any allocation.
3. **Deposits over the quota are dropped silently**, and a Contact Mailbox takes deposits
   from anyone. Cosign shows gaps and can send again, but a stranger who knows the address
   can fill the quota. Pairwise Mailboxes for established cosigners would avoid this, and
   would rotate weekly as well.
4. **A fetch that the caller confirms.** The client moves its cursor before the caller has
   stored the messages. A crash in between loses them until the sender sends again.

## Stays in Cosign

- Identities, cards, fingerprints, and RFC 10073 signatures.
- Frames: binding to session, policy and recipient; sequence numbers; chunks.
- The setup rules, and the gate that no policy is usable before n acknowledgements.
- Running devtool, and the CLI.

## Before Mainnet

These are known and deliberately left for later. None may stay open on Mainnet.

- **Identity files are encrypted at rest** (REVIEW.md L8). Today `identity.json` holds the
  signing key and the mailbox key in clear, readable only by its owner. Whoever copies it
  can speak as that cosigner and read its mailbox, though not spend. Encrypt it with a
  passphrase, or with devtool's age identity, which the user protects already.
- **Hybrid ML-KEM encryption in Post**, with forward secrecy (README, Security status).
- **The independent cryptographic review** of the protocol and the code.

## Questions for the human review

1. `src/composite.rs`: the use of RFC 10073, and the choice of `ml-dsa` without an audit.
2. SPEC.md section 4: is everything that the cosigners must agree on in the session hash?
   Version 2 added the Post payload type and the devtool commit.
3. SPEC.md section 7: refusing for good on a conflict lets any one cosigner end a setup. We
   chose that over continuing with someone who contradicts itself. Since version 2 the
   Ready round makes sure that a refusal can only happen while no honest cosigner has
   shown an address, and that an equivocation is proven with the signed messages, so the
   others learn who it was. Check that argument (SPEC.md section 7, "Why step 5").
4. Identity files are not encrypted at rest. A passphrase, or devtool's age identity, could
   protect them.
