# Zunker Cosign wire protocol, version 1

Status: draft, implemented by this repository, **not reviewed**. Testnet and regtest only.

MUST, SHOULD and MAY are as in BCP 14. Integers are little-endian. `||` is
concatenation. `H_p(x)` is BLAKE2b with a 32-byte output and the 16-byte personalization
`p`. "Policy" and "key batch" are those of ZIP 48 Revision 1, in devtool's provisional
binary encoding (`ZPQM` version 1).

## 1. Parties

A wallet has n cosigners, 2 to 20. One of them is the *coordinator*. It sends the policy
and has no other privilege. Each cosigner has one long-term *identity*.

Out of band, over a channel where they recognize each other, the cosigners exchange once:
their fingerprints (section 3); and for each wallet its name, network, k, n, number of
keys, who the coordinator is, and the coordinator's join code (section 4). The join code
is not secret.

## 2. Transport

Each frame (section 5) is the `payload` of one Post Envelope, with payload type `0x5A43`
(provisional) and an expiry of 30 days. It is sent as a *first* Envelope to the Contact
Mailbox of the recipient's mailbox address. Post encrypts it end to end to that address,
pads it to 2048, 32768 or 262144 bytes, and carries it over a Tor circuit of its own.
Cosign uses no Conversations.

Post authenticates no sender. This protocol does not rely on Post for authentication,
integrity, order, freshness or delivery; only for confidentiality.

## 3. Identity

An identity has two keys, both generated for this purpose alone:

- a *signing key* for `id-MLDSA65-Ed25519-SHA512`, the composite of ML-DSA-65 and Ed25519
  in RFC 10073. Public keys are 1984 bytes, signatures 3373 bytes. Both components MUST
  verify. Ed25519 verification is strict (no small-order points, no malleability).
- an Orchard key whose testnet Unified Address is the *mailbox address*. It receives
  messages only. It is a testnet address on regtest too.

A *card* is a JSON file with the fields `format` (`zunker-cosign-card-1`), `name`,
`signing_key` (hex) and `mailbox`. A name is 1 to 32 characters of `A-Z a-z 0-9 . _ -` and
space, starts with a letter or digit, and does not end with a space.

```
fingerprint = H_"ZCosignIdentity1"(len(name)[1] || name || signing_key[1984] || mailbox)
```

It is shown as eight groups of eight hex characters. A card MUST NOT be used until its
fingerprint was compared, in full, with one that the cosigner itself gave.

**Why these crates.** Signatures use RustCrypto's `ml-dsa` 0.1.3 and `ed25519-dalek`
3.0.0.

- Both are pure Rust, released within the last six months, and widely used. `ed25519-dalek`
  is already part of Post's dependency tree.
- `ml-dsa` had one RustSec advisory, a signing side channel (RUSTSEC-2025-0144), fixed
  before 0.1.0. **It has never been independently audited**, as its README says.
- Considered instead: `libcrux-ml-dsa`, which has formally verified parts, but is
  pre-release (0.0.x) with four advisories in 2026; `fips204`, which had an advisory
  fixed only four days before this was written; `aws-lc-rs`, which brings a C library and its build.
- The combination is RFC 10073's, not our own. The implementation is checked against the
  test vectors of its working group.

`src/composite.rs` is the only file that touches these crates, so replacing one is a local
change.

## 4. Session

```
session = H_"ZCosignSession_1"(network[1] || len(name)[1] || name || k[1] || n[1] || keys[4]
            || fingerprint_1 || ... || fingerprint_n || coordinator_fingerprint || code[16])
```

`network` is 1 for Testnet and 2 for regtest; Mainnet has no value. `name` is the wallet's.
The fingerprints are sorted as byte strings; this is the *roster order*. `code` is 16
random bytes from the coordinator.

Every cosigner computes `session` from what *its own user* stated. Cosigners who disagree
about anything in it are in different sessions and reject each other's messages. Names,
signing keys and mailboxes in a roster MUST be pairwise distinct.

## 5. Frames

```
offset  size
     0     4  magic "ZCSG"
     4     1  version = 1
     5     1  kind (section 6)
     6     1  network
     7    32  session
    39    32  policy        the policy hash, or zero
    71    32  sender        fingerprint
   103    32  recipient     fingerprint
   135     8  seq
   143     8  created       sender's clock, Unix seconds; for display only
   151     2  index
   153     2  count
   155     4  total         length of the whole payload
   159    32  payload_hash  H_"ZCosignPayload_1"(payload)
   191     -  chunk
     -  3373  signature
```

The signature is by the sender's signing key over everything before it, with the RFC 10073
context `zunker-cosign/v1/frame`. Every frame is signed separately for each recipient.

**Chunks.** A payload has 1 to 4194304 bytes. It is split into `count = ceil(total /
258536)` chunks, all of 258536 bytes except the last. Other splits are invalid. The frames
of one message differ only in `index`, `chunk` and `signature`. Each is signed, so nothing
unauthenticated is ever buffered.

**Sequence numbers.** `seq` counts the messages from this sender to this recipient in this
session, from 1. A sender MUST store the frames before it sends them, so that it never signs
two messages with one number. Sending a message again means sending the same frames.

**Receiving.** A frame is accepted only if, in this order:

1. it has exactly the form above;
2. `network` and `session` are the wallet's;
3. `sender` is another cosigner of the roster, and the signature is valid under its card;
4. `recipient` is the receiver;
5. the setup was not refused (section 7);
6. `seq` was not completed before, and this `index` of it is new. The same content again is
   a *replay*; other content is a *reused number*. Both are rejected;
7. when all chunks are here, they hash to `payload_hash`;
8. the payload decodes, with no bytes left over, and `policy` follows section 6.

Order is not required, since servers can reorder. A receiver SHOULD show the user the
numbers that are missing. At most 8 incomplete messages are held per sender.

A rejected frame MUST NOT change any other state, except that a *conflict* (section 7)
ends a setup. Frames for an unknown session are kept, at most 512, because they can belong
to a wallet that the user has not joined yet.

## 6. Messages

Every message goes to every other cosigner.

| Kind | Name | `policy` | Payload |
|---|---|---|---|
| 1 | KeyBatch | zero | the key batch |
| 2 | PolicyProposal | hash of the payload | the policy |
| 3 | PolicyAck | the policy | `policy_hash[32] \|\| batch_digest_1[32] \|\| ... \|\| batch_digest_n[32] \|\| ack_signature[3373]` |
| 4 | PcztProposal | the policy | the PCZT |
| 5 | SignedCopy | the policy | `proposal_id[32] \|\| PCZT` |
| 6 | Status | the policy, or zero | `code[1] \|\| proposal_id[32] \|\| txid[32] \|\| text` |

- The policy hash is `H_"ZcashPQMultisigP"(policy)`, which is the policy ID that devtool
  prints.
- **A KeyBatch cannot be bound to the policy**, because the policy is made from it. It is
  bound to the session, and the policy is then bound to it: each PolicyAck covers the
  digests of all key batches.
- `batch_digest = H_"ZCosignKeyBatch1"(key batch)`, in roster order.
- `ack_signature` is over `session || policy_hash || batch_digest_1 || ... || batch_digest_n`
  with the context `zunker-cosign/v1/policy-ack`. It names no recipient, so it can be kept
  and shown to others as proof of who approved what.
- `proposal_id = H_"ZCosignProposal1"(PCZT)`.
- Status codes: 1 ready, 2 refused, 3 broadcast. `text` is at most 200 characters of
  printable ASCII. `txid` is in display order. A status is a claim of its sender, shown to
  the user; no rule depends on it.

A receiver that has no policy yet keeps PcztProposals and SignedCopies, and drops those
bound to another policy as soon as it has one.

## 7. Setup

Each cosigner:

1. Makes its key batch and sends it to all. It takes the first batch of each other cosigner.
2. With all n batches, **builds the policy itself**: its own k and name, and the batches in
   roster order. The coordinator sends the result as the PolicyProposal. Every other
   cosigner compares the PolicyProposal with its own result, byte for byte.
3. Derives its own keys from its seed and checks them in the policy (devtool `check`), and
   checks that devtool reads the same policy ID, k and n. Then it sends its PolicyAck.
4. With a PolicyAck of every cosigner, its own included, where each has this policy hash and
   exactly the batch digests that this cosigner computed, records the policy (devtool
   `accept`).

**Until step 4 is complete, a cosigner MUST NOT use the policy**: show an address, propose,
sign or finalize. The implementation checks all n acknowledgement signatures again on every
such use, and that the digest of its own batch is the one it recorded when it made it.

A cosigner MUST refuse the setup for good if step 2 or 3 fails, if a PolicyAck differs from
its own, or if a cosigner sends a second, different KeyBatch, PolicyProposal or PolicyAck.
It then sends a Status (refused), and the cosigners start again with a new code. After step 4
such a second message is only rejected: one cosigner must not be able to block the funds of
the others.

This meets the rule of ZIP 48 that a wallet establishes the authenticity of each other
cosigner's batch independently, also when the batch arrives inside a policy: every batch
comes from its owner, under its owner's signature. Cosign therefore passes every other
cosigner to devtool's `accept --confirmed`.

## 8. Spending

1. Any cosigner makes a PCZT and sends it as a PcztProposal.
2. A cosigner that agrees signs *the stored policy's* coins in it. devtool shows every
   payment and the fee first. The result goes to all as a SignedCopy, one per cosigner and
   proposal.
3. Anyone with k SignedCopies merges them *with the original proposal*, so that a copy of
   another PCZT fails, then finalizes, submits, and sends a Status (broadcast).

A SignedCopy proves who sent it, not that the signature inside is valid. Validity is
checked in step 3. A bad copy can make that fail; the user then names other signers.

## 9. Limits

- Confidentiality rests on Post, whose key agreement is not post-quantum.
- No forward secrecy: the mailbox key decrypts all messages still held anywhere.
- Contact Mailboxes do not rotate. A server sees how many Envelopes of which size class a
  mailbox gets, and when, though not who sends or fetches them.
- Identities cannot be rotated or revoked; a lost one needs a new wallet.
- At most 256 proposals and 256 signed copies of each cosigner are kept per wallet.
- A policy cannot be extended with more keys, because devtool cannot do that yet.
