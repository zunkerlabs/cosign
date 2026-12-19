# Design choices, next steps, and what should move upstream

Notes from building milestone 1 against devtool PR #283 and ZIP 48 Revision 1 at
`72ebb6c`, and milestone 2 against devtool main at `8bb1378` (the merge of PR #283, built
on the released librustzcash crates). Nothing has been posted anywhere.

## Encryption: X-Wing (milestone 2, REVIEW.md M4)

Since wire version 3, Cosign encrypts every frame to its recipient itself (SPEC.md section
5.1).

**The KEM is X-Wing** (draft-connolly-cfrg-xwing-kem: X25519 and ML-KEM-768), through
RustCrypto's `x-wing` 0.1.1. The milestone allowed X-Wing if a maintained crate exists and
passes the draft's vectors, and a combiner of our own otherwise. The crate qualifies:

- It is maintained by RustCrypto, who also maintain `ml-dsa`, `ml-kem` and the AEAD and
  HKDF crates used here. 0.1.0 was released on 2026-07-08 and 0.1.1 on 2026-10-01.
- The draft's test vectors at its current revision (-11, commit `984c2f7`) are byte for
  byte the ones the crate tests. `x_wing_draft_vectors` checks them again, through
  Cosign's own `KemPublicKey::encapsulate` (a test-only hook supplies the randomness). Its description says "draft 06", but key generation, the
  combiner and the vectors have not changed since.
- It builds on `ml-kem` 0.3.8, which passes the NIST ACVP vectors for ML-KEM-768
  (`nist_acvp_ml_kem_768_vectors`), and on `x25519-dalek` 3.0.0, which Post uses already.
- It has not been independently audited, as its README says.

**Why not our own combiner.** X-Wing's combiner has a published proof, and the draft
fixes it, so two implementations agree byte for byte. A combiner of our own, like the
BLAKE2b one of zunkerlabs/post PR #30 (`BLAKE2b-256("Zcash_WMsgPQComb", κ ‖ ss ‖ ek ‖ ct ‖
rcv ‖ epoch)`), would be one more thing to review. X-Wing hashes `ct_X` and `pk_X` but by
design neither `ct_M` nor `pk_M`; Cosign binds those too, outside the KEM: the HKDF salt is
a BLAKE2b hash of the whole ciphertext, and the HKDF info holds a BLAKE2b hash of the
recipient's whole KEM key. So the binding
that PR #30 asks for (both shared secrets, both ciphertexts, the recipient's public keys)
holds here as well.

**Why in Cosign, not in Post.** Post PR #30 upgrades a Conversation to ML-KEM after its
first Envelope. Cosign sends only first Envelopes (SPEC.md section 2), so it would never be
upgraded. Post's classical layer stays, but hides nothing of Cosign's any more: an
encrypted frame shows only its magic, its version and the KEM ciphertext (REVIEW-M2.md M1).
The key is bound to what the recipient knows before decrypting (version, network, its own
fingerprint and the hash of its own KEM key) and to the whole ciphertext. The wallet,
policy, sender, number and chunk come from the signed header inside, after decryption.

**Degenerate KEM keys.** `x-wing` accepts an X25519 half of small order and an ML-KEM `t̂`
of all zeros; each makes one half of X-Wing worthless. Cosign rejects both itself, and runs
FIPS 203's encapsulation key check on `t̂` itself, wherever a card or identity is read or
made (REVIEW-M2.md M2).

**`encapsulate_deterministic`.** Cosign calls it with 64 bytes from the operating system,
as `encapsulate_with_rng` does inside the crate, so that a failure of the random generator
is an error and not a panic. It is public but `#[doc(hidden)]` in `x-wing` 0.1.1, whether
or not `hazmat` is on, so not covered by semver: Cosign does not enable `hazmat`, pins
`x-wing` to `=0.1.1`, calls the function from one wrapper only, and
`the_hidden_encapsulation_is_unchanged` recomputes it from ML-KEM, X25519 and the combiner.

## Forward secrecy: the next step, not built

Milestone 2 does not include forward secrecy. Half of it would be worse than none: an
epoch key that rotates, but whose old secrets stay on disk, only looks like forward
secrecy. Today the KEM key on the card is long-term, so a stolen identity file decrypts
every recorded frame sent to it.

The design for the next milestone, wire version 4:

1. **Epoch keys.** Each cosigner makes a new X-Wing key each week (epoch `e`), and signs
   `fingerprint || e || not_after || kem_key` with the context
   `zunker-cosign/v4/epoch-key`. The card key of version 3 is already signed over
   `fingerprint || H(kem_key) || epoch (0) || not_after`; it is used only until a cosigner
   holds an epoch key of the recipient. Once an identity has published an epoch key, a
   statement of epoch 0 is no longer accepted from it. The fingerprint stays the identity's
   signing key only (SPEC.md section 3), so rotation needs no new comparison.
2. **Distribution in band.** A new message kind, EpochKey, goes to every cosigner of every
   wallet that the identity is in, encrypted like any frame. A cosigner that is offline
   for a week just gets it later; until then others encrypt to the previous key.
3. **Which key.** A sender encrypts to the newest epoch key of the recipient whose
   `not_after` has not passed, and binds `e` into the key; the recipient tries its few
   live epoch keys, so `e` need not travel in clear. The
   outbox already keeps signed frames and encrypts at each send, so a frame that is sent
   again goes to the current key.
4. **Deletion.** A recipient deletes the secret of epoch `e` after a grace period. It must
   be longer than Post's Envelope expiry (30 days today) and the time a cosigner may be
   offline, or messages that wait in a mailbox can no longer be decrypted. Four weeks of
   grace with a 30-day expiry does not work; either Cosign sends with a 7-day expiry, or the
   grace is 5 weeks. The secret of the card key is deleted once every cosigner of every
   wallet confirmed an epoch key (by a message encrypted to it).
5. **What it gives.** Someone who copies an identity file can read recorded frames of the
   last few weeks only, not the setup or older spends. It does not hide which mailbox gets
   how much traffic; a rotating Pairwise Mailbox in Post (below, "Zunker Post" 3) would.
6. **Tests.** Rollover during a setup, a cosigner offline past the grace period, a frame
   sent again after a rollover, an EpochKey signed by another identity, an epoch key whose
   `not_after` passed, and a check that deleted secrets are gone from the identity file.

Deleting a file is best effort on SSDs and in backups; the identity file should be
encrypted at rest first (Before Mainnet, below).

## ZIP 48 text

1. **The policy encoding and hash are now specified** (`Z48P`, `ZcashZIP48Policy`). Cosign's
   policy hash is ZIP 48's. devtool still writes `ZPQM`, so Cosign re-encodes a devtool policy
   as `Z48P` to hash it (`src/zip48.rs`); once devtool writes `Z48P`, that step goes away.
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

0. **Write ZIP 48's `Z48B` and `Z48P`.** devtool at main still writes its provisional `ZPQM`
   encoding and prints its own policy ID, not ZIP 48's policy hash. Cosign then carries the
   ZIP 48 objects as they are, and needs no re-encoding and no name check of its own.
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

5. **Next integration target: cosigners with a hardware signer** (zcash/zcash-devtool#290,
   for issue #289, open). A cosigner whose seed is on a device such as a Keystone runs
   `multisig hardware-key-request` and `hardware-key-batch` in place of `key-batch`, and
   `check --hardware` and `accept --hardware`; a spend goes to the device with `pczt to-qr`
   and comes back with `pczt from-qr`. For Cosign that means: a per-cosigner choice of
   seed or hardware signer at `init` and `join`; running the two key-batch steps with the
   user scanning in between; passing `--hardware` in place of the age identity; and
   carrying the PCZT to and from the device in `sign`. The channel and the wire protocol
   do not change, since the key batch and the signed copy are the same files. Not
   implemented until #290 is merged.

## librustzcash

1. **The policy and key batch types** (zcash/librustzcash#3657, #3667). With them Cosign
   could link the library, and not run a binary and pass files.
2. **PCZT signature status** (zcash/librustzcash#3660), for devtool's item 3.
3. **Tracking threshold coins** (zcash/librustzcash#3662), so that a proposal can choose an
   amount and pay change.

## Zunker Post

1. **Post-quantum key agreement** (zunkerlabs/post#30). Cosign now encrypts its frames
   itself, with X-Wing (above), because PR #30 upgrades Conversations and Cosign uses none.
   Post's first Envelope stays classical, but since REVIEW-M2.md M1 it hides nothing of
   Cosign's: the frame inside is opaque without the recipient's X-Wing key. A post-quantum
   first Envelope in Post would still protect Post's own fields.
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
- Encrypting each frame to its recipient, with X-Wing, while Post's first Envelope is
  classical.
- The setup rules, and the gate that no policy is usable before n acknowledgements.
- Running devtool, and the CLI.

## Before Mainnet

These are known and deliberately left for later. None may stay open on Mainnet.

- **Identity files are encrypted at rest** (REVIEW.md L8). Today `identity.json` holds the
  signing key and the mailbox key in clear, readable only by its owner. Whoever copies it
  can speak as that cosigner and read its mailbox, though not spend. Encrypt it with a
  passphrase, or with devtool's age identity, which the user protects already.
- **Forward secrecy** (above): rotating epoch keys, with old secrets deleted.
- **The independent cryptographic review** of the protocol and the code, including the
  encryption of wire version 3, which is new.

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
5. `src/encryption.rs` and SPEC.md section 5.1: the X-Wing encryption of wire version 3.
   In particular the label and the salt (is anything missing that a re-addressed or
   replayed ciphertext could exploit?), the byte comparison of the bound fields with the
   signed header inside, the checks against degenerate KEM keys, and the use of
   `encapsulate_deterministic` with OS randomness. REVIEW-M2.md is the internal review of
   this; its findings are fixed.
