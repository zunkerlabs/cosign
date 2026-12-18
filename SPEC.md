# Zunker Cosign wire protocol, version 3

Status: draft, implemented by this repository, **not reviewed**. Testnet and regtest only.

Version 3 encrypts every frame to its recipient with a hybrid post-quantum KEM, X-Wing
(X25519 and ML-KEM-768), under keys that the cards carry and that the identities sign
(sections 3 and 5.1, REVIEW.md M4). Version 2 added the Ready round and signed refusals
with evidence (REVIEW.md H1), and bound the session to the payload type and the devtool
commit. Messages, cards and identity files of version 2 are rejected with an error that
says so; set the wallet up again with new identities.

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

Each frame (section 5), encrypted to its recipient (section 5.1), is the `payload` of one
Post Envelope, with payload type `0x5A43` (provisional) and an expiry of 30 days. It is
sent as a *first* Envelope to the Contact Mailbox of the recipient's mailbox address. Post
encrypts it once more, end to end to that address, with classical key agreement, pads it
to 2048, 32768 or 262144 bytes, and carries it over a Tor circuit of its own. Cosign uses
no Conversations.

Post authenticates no sender. This protocol does not rely on Post for authentication,
integrity, order, freshness, delivery or the confidentiality of what the frames carry.
Post's own encryption only hides the cleartext header of section 5.1 from the network
and the server.

## 3. Identity

An identity has three keys, all generated for this purpose alone:

- a *signing key* for `id-MLDSA65-Ed25519-SHA512`, the composite of ML-DSA-65 and Ed25519
  in RFC 10073. Public keys are 1984 bytes, signatures 3373 bytes. Both components MUST
  verify. Ed25519 verification is strict (no small-order points, no malleability).
- a *KEM key* for X-Wing (draft-connolly-cfrg-xwing-kem): a 32-byte seed, and the public
  key `pk_M[1184] || pk_X[32]` of ML-KEM-768 and X25519. Frames to this cosigner are
  encrypted to it (section 5.1).
- an Orchard key whose testnet Unified Address is the *mailbox address*. It receives
  messages only. It is a testnet address on regtest too.

A *card* is a JSON file with the fields `format` (`zunker-cosign-card-2`), `name`,
`signing_key` (hex), `mailbox`, `kem_key` (hex) and `kem_signature` (hex). A name is 1 to
32 characters of `A-Z a-z 0-9 . _ -` and space, starts with a letter or digit, and does not
end with a space.

```
fingerprint   = H_"ZCosignIdentity1"(len(name)[1] || name || signing_key[1984] || mailbox)
kem_signature = Sign(signing_key, "zunker-cosign/v3/kem-key", fingerprint || kem_key[1216])
```

The fingerprint is shown as eight groups of eight hex characters. A card MUST NOT be used
until its fingerprint was compared, in full, with one that the cosigner itself gave.

The fingerprint does not cover the KEM key; the identity's signature does. A receiver
MUST reject a card whose `kem_signature` does not verify under its `signing_key`, whose
`kem_key` is not 1216 bytes, or whose ML-KEM half fails the encapsulation key check of
FIPS 203, section 7.2. So nobody but the identity can put a KEM key on its card, and a key
that is only classical or only post-quantum cannot be put there at all. Signing the KEM
key, rather than hashing it into the fingerprint, lets a later version rotate it under the
same fingerprint (DESIGN-NOTES.md, "Forward secrecy").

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

**Why X-Wing, and these crates.** Encryption uses RustCrypto's `x-wing` 0.1.1, on `ml-kem`
0.3.8 and `x25519-dalek` 3.0.0, with `hkdf` 0.13 and `chacha20poly1305` 0.11.

- X-Wing is a hybrid KEM with a published security proof that holds if either X25519 or
  ML-KEM-768 holds. Its combiner, `SHA3-256(ss_M || ss_X || ct_X || pk_X || label)`, is
  fixed by the draft, so Cosign does not invent one.
- The crate passes the draft's test vectors (at its current revision, -11) through the
  same function that Cosign calls, and `ml-kem` passes the NIST ACVP vectors for
  ML-KEM-768. Like `ml-dsa`, **neither has been independently audited**.
- `x25519-dalek`, `hkdf` and `chacha20poly1305` are already part of Post's dependency tree.

`src/encryption.rs` is the only file that touches these crates.

## 4. Session

```
session = H_"ZCosignSession_3"(network[1] || len(name)[1] || name || k[1] || n[1] || keys[4]
            || payload_type[2] || devtool_commit[20]
            || fingerprint_1 || ... || fingerprint_n || coordinator_fingerprint || code[16])
```

`network` is 1 for Testnet and 2 for regtest; Mainnet has no value. `name` is the wallet's.
`payload_type` is the Post payload type of section 2 (`0x5A43`), and `devtool_commit` the
zcash-devtool commit that the implementation pins. Two builds that differ in either are in
different sessions from the start, and do not fail later with a refusal. The fingerprints
are sorted as byte strings; this is the *roster order*. `code` is 16 random bytes from the
coordinator.

Every cosigner computes `session` from what *its own user* stated. Cosigners who disagree
about anything in it are in different sessions and reject each other's messages. Names,
signing keys, mailboxes and KEM keys in a roster MUST be pairwise distinct.

## 5. Frames

```
offset  size
     0     4  magic "ZCSG"
     4     1  version = 3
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
context `zunker-cosign/v3/frame`. Every frame is signed separately for each recipient. A
frame names its sender and is valid under its card alone, so anyone with the cards can
check a frame that was addressed to someone else. Section 7 uses this for evidence.

**Chunks.** A payload has 1 to 1048576 bytes. It is split into `count = ceil(total /
257256)` chunks, all of 257256 bytes except the last: a frame of a full chunk, encrypted,
is the largest Post payload, 262100 bytes. Other splits are invalid. The frames
of one message differ only in `index`, `chunk` and `signature`. Each is signed, so nothing
unauthenticated is ever buffered. A KeyBatch or PolicyProposal has at most 131072 bytes,
so it is always one frame.

**Sequence numbers.** `seq` counts the messages from this sender to this recipient in this
session, from 1. A sender MUST store the frames before it sends them, so that it never signs
two messages with one number. Sending a message again means sending the same frames.

**Receiving.** A frame is accepted only if, in this order:

0. it was decrypted as in section 5.1;
1. it has exactly the form above;
2. `network` and `session` are the wallet's;
3. `sender` is another cosigner of the roster, and the signature is valid under its card;
4. `recipient` is the receiver;
5. the setup was not refused (section 7), or the frame is a Refuse;
6. `total` is at most the largest payload of its kind (section 9);
7. `seq` was not completed before, and this `index` of it is new. The same content again is
   a *replay*; other content is a *reused number*. Both are rejected. A receiver may forget
   numbers below the highest one up to which all arrived, and reject anything below it as
   a replay;
8. a new message fits in the storage limits of section 9;
9. when all chunks are here, they hash to `payload_hash`;
10. the payload decodes, with no bytes left over, and `policy` follows section 6.

Order is not required, since servers can reorder. A receiver SHOULD show the user the
numbers that are missing.

A rejected frame MUST NOT change any other state, except that its signed content may be
evidence of equivocation (section 7).

## 5.1 Encryption

Every frame is signed first (section 5) and then encrypted to its recipient alone, with a
fresh X-Wing encapsulation for each frame, and for each time it is sent:

```
offset  size
     0     4  magic "ZCSE"
     4     1  version = 3
     5     1  network
     6    32  session
    38    32  policy
    70    32  sender
   102    32  recipient
   134     8  seq
   142     2  index
   144  1120  ct            X-Wing ciphertext, ct_M[1088] || ct_X[32]
  1264     -  sealed        ChaCha20-Poly1305 of the signed frame, with its 16-byte tag
```

Bytes 0 to 143 are the *cleartext header*. Every field after the version is copied from
the signed frame inside. Then:

```
(ct, ss)     = XWing.Encaps(kem_key of the recipient's card)
salt         = H_"ZCosignKemBind_3"(ct || kem_key of the recipient)
info         = "zunker-cosign/v3/frame-key" || cleartext header
key || nonce = HKDF-SHA-256(salt, ss, info, 44)        key 32 bytes, nonce 12 bytes
sealed       = ChaCha20-Poly1305(key, nonce, aad = cleartext header || ct, frame)
```

The key is used for one frame only, so a fixed nonce per key is safe; the nonce is
derived anyway. The label (`info`) binds the wire version, the network, the session (the
wallet), the policy, the sender, the recipient, the sequence number and the chunk. The
salt binds both halves of the ciphertext and both halves of the recipient's KEM key,
beyond what X-Wing's own combiner binds.

A receiver:

1. rejects a payload that begins with `ZCSG`, the magic of an unencrypted frame, with an
   error that names its version when that is 1 or 2, and a payload whose version byte is
   not 3, also with an error that names an earlier version;
2. rejects a payload of 1280 bytes or fewer, or of more than 262100;
3. rejects a payload whose `recipient` is not its own fingerprint;
4. decapsulates `ct` with its own KEM key, derives the key and nonce as above, and rejects
   the payload if the tag does not verify;
5. rejects the frame inside if it does not parse (section 5), or if any of its network,
   session, policy, sender, recipient, seq and index differs from the cleartext header.

The frame inside then goes through the rules of section 5, signature first.

**Why this cannot be re-addressed.** A ciphertext for cosigner A decapsulates under A's KEM
key only; with B as the `recipient`, B derives another key and the tag fails. If A itself
decrypts the frame and encrypts it to B, the signed header inside still names A, so step 5
rejects it under a header that names B, and section 5 rejects it under one that names A.
Changing the signed header breaks the sender's signature.

**Why neither half alone is enough.** There is one mode; nothing is negotiated, and no
message says which algorithm it uses. X-Wing's shared secret is a hash of both component
secrets, so whoever lacks either one cannot derive the key. A card key with one half
missing, or with one half replaced, fails its length check or its signature.

## 6. Messages

Every message goes to every other cosigner.

| Kind | Name | `policy` | Payload |
|---|---|---|---|
| 1 | KeyBatch | zero | the key batch |
| 2 | PolicyProposal | hash of the payload | the policy |
| 3 | PolicyAck | the policy | `policy_hash[32] \|\| batch_digest_1[32] \|\| ... \|\| batch_digest_n[32] \|\| ack_signature[3373]` |
| 4 | PcztProposal | the policy | the PCZT |
| 5 | SignedCopy | the policy | `proposal_id[32] \|\| PCZT` |
| 6 | Status | the policy | `code[1] \|\| proposal_id[32] \|\| txid[32] \|\| text` |
| 7 | Ready | the policy | `policy_hash[32] \|\| ack_1 \|\| ... \|\| ack_n \|\| ready_signature[3373]` |
| 8 | Refuse | the policy, or zero | `reason[1] \|\| accused[32] \|\| count[1] \|\| (type[1] \|\| length[4] \|\| body) * count` |

- The policy hash is `H_"ZcashPQMultisigP"(policy)`, which is the policy ID that devtool
  prints.
- **A KeyBatch cannot be bound to the policy**, because the policy is made from it. It is
  bound to the session, and the policy is then bound to it: each PolicyAck covers the
  digests of all key batches.
- A key batch MUST be devtool's binary key batch (`ZPQM`, version 1, type 2) for the
  wallet's network, and the name in it MUST be the sender's name on its card. devtool's
  `accept` confirms cosigners by that name.
- `batch_digest = H_"ZCosignKeyBatch1"(key batch)`, in roster order.
- `ack_signature` is over `session || policy_hash || batch_digest_1 || ... || batch_digest_n`
  with the context `zunker-cosign/v3/policy-ack`. It names no recipient, so it can be kept
  and shown to others as proof of who approved what.
- `proposal_id = H_"ZCosignProposal1"(PCZT)`.
- **Status.** The only code is 3, *broadcast*: the sender submitted the transaction of
  `proposal_id`, whose ID is `txid` in display order. `text` is at most 200 characters of
  printable ASCII; this implementation sends none. A receiver MUST reject a Status whose
  `policy` is not its policy, or that names a proposal it does not hold. A status is a
  claim of its sender, shown to the user as such; no rule depends on it.
- **Ready.** Each `ack_i` is the PolicyAck payload of cosigner i, in roster order, all with
  this policy hash. `ready_signature` is over `session || policy_hash || transcript` with
  the context `zunker-cosign/v3/ready`, where

  ```
  transcript = H_"ZCosignAckList_3"(session || policy_hash
                 || fingerprint_1 || policy_1 || batch_digests_1 || ... || fingerprint_n || policy_n || batch_digests_n)
  ```

  It leaves the acknowledgement signatures out, since ML-DSA signatures are randomized. A
  receiver checks every acknowledgement in it under its cosigner's card, and the Ready
  signature under the sender's.
- **Refuse.** `accused` is a fingerprint of the roster, or zero. It is non-zero exactly
  for the reasons that name a cosigner. Reasons:

  | Reason | Name | Accuses |
  |---|---|---|
  | 1 | Equivocation: `accused` signed two messages that contradict each other | yes |
  | 2 | PolicyMismatch: the coordinator's policy is not the policy of the batches | no |
  | 3 | AckMismatch: `accused` acknowledged other batches or another policy | yes |
  | 4 | InvalidBatch: `accused` sent a key batch of another name, type or network | yes |
  | 5 | BatchesUnusable: devtool makes no policy of the batches | no |
  | 6 | OwnKeysMissing: the sender's own keys are not in the policy | no |
  | 7 | DevtoolDisagrees: devtool reads another policy ID or threshold | no |

  At most 8 pieces of evidence. Type 1 is `fingerprint[32] || PolicyAck payload`; type 2 is
  `fingerprint[32] || Ready payload`; type 3 is a whole frame of a KeyBatch or
  PolicyProposal of this session, as its sender signed it, to any recipient. A receiver
  MUST check every piece under the cards of the session, and reject the whole Refuse if
  one fails. No text of the sender's machine is sent.

A receiver that has no policy yet keeps PcztProposals, SignedCopies and Ready statements,
and drops those bound to another policy as soon as it has one.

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
   `accept`), and sends its **Ready** statement over those n acknowledgements.
5. Holds a Ready statement of every cosigner, its own included, with this policy hash and
   the same transcript as its own. Only now is the setup *complete*.

**Why step 5.** Step 4 makes each cosigner wait for n acknowledgements that it holds. It
does not make the honest cosigners agree with *each other*: a cosigner can send different
acknowledgements to different people, so that one honest cosigner completes step 4 and
another refuses. Without step 5, the first would show an address, coins would arrive, and
the second would never sign: one cosigner could hold the funds to ransom (REVIEW.md H1).
With it, a cosigner that completed step 5 holds a Ready statement from every other
cosigner, so every honest cosigner has recorded the policy and said Ready, and step 4 below
makes sure each of them will sign.

**What may be used when.**

| Use | Needs |
|---|---|
| Sign a proposal, finalize | step 4 complete: n acknowledgements checked again, the policy recorded, own Ready sent |
| Propose | step 5 complete |
| Show an address | step 5 complete, no cosigner caught equivocating, no cosigner refused |

The implementation checks all n acknowledgement signatures again on every such use, and that
the digest of its own batch is the one it recorded when it made it.

**Refusing.** Before it sent its Ready statement, a cosigner MUST refuse the setup for good
if step 2 or 3 fails, if a PolicyAck differs from its own, if a key batch is invalid, or if
it catches a cosigner equivocating. It then sends a Refuse with evidence: the messages that
made it refuse, as they were signed. The cosigners start again with a new code. **After it
sent its Ready statement, a cosigner never refuses**: others may hold n Ready statements and
coins may be in the wallet. It still catches and announces cheaters, and no longer shows
addresses, but it keeps signing, so that the coins can always leave the wallet.

**Equivocation.** A cosigner X is *caught* when the receiver holds two statements that X
signed in this session and that cannot both be honest:

- two PolicyAcks with a different policy hash or different batch digests;
- two KeyBatch frames, or two PolicyProposal frames, with different payloads;
- a KeyBatch frame whose digest is not the digest for X in a PolicyAck of X;
- a PolicyProposal frame whose hash is not the policy hash of a PolicyAck of X.

Acknowledgements inside a Ready statement count as statements of their signers. On catching
X, a cosigner sends a Refuse (Equivocation, X) with the two statements, once. A receiver
checks them and then holds them itself, so it catches X too. A PolicyAck that differs from
one's own is not yet proof: either its signer lied, or the owner of a batch sent different
batches to different cosigners. The refusal (AckMismatch) therefore carries that PolicyAck,
the disputed batch frames as they came, and their owners' PolicyAcks, so that whoever holds
the other half of the contradiction catches the cheater, and announces it to all.

This meets the rule of ZIP 48 that a wallet establishes the authenticity of each other
cosigner's batch independently, also when the batch arrives inside a policy: every batch
comes from its owner, under its owner's signature. Cosign therefore passes every other
cosigner to devtool's `accept --confirmed`.

**Before a join.** Frames for a session that the receiver has not joined are held only if
a cosigner whose card the receiver has (in another wallet, or listed with `expect` for the
wallet it will join) signed them, and only up to 64 per sender and 256 per session; the
oldest stay. Frames of anyone else are deleted at once, so they never take the place of a
known cosigner's.

## 8. Spending

1. Any cosigner whose setup is complete makes a PCZT and sends it as a PcztProposal.
2. A cosigner that agrees signs *the stored policy's* coins in it. devtool shows every
   payment and the fee first. The result goes to all as a SignedCopy, one per cosigner and
   proposal.
3. Anyone with k SignedCopies merges them *with the original proposal*, so that a copy of
   another PCZT fails, then finalizes, submits, and sends a Status (broadcast).

A SignedCopy proves who sent it, not that the signature inside is valid. Validity is
checked in step 3. A bad copy can make that fail; the user then names other signers.

devtool reaches the lightwalletd server in steps 1 and 3 over its built-in Tor client
(`--connection tor`), and fails if Tor cannot be reached, unless the user chose `--no-tor`
for the wallet. A server on localhost is reached directly.

**The outbox.** A sender keeps every frame until the recipient has shown, by a message it
signed, that it has it: setup messages once the recipient's Ready statement arrived (it
needs them all), a proposal once the recipient's SignedCopy for it arrived, and everything
about a proposal once a broadcast Status for it arrived. Ready statements and refusals are
kept.

## 9. Limits

- Confidentiality of the frames is hybrid post-quantum (section 5.1). The cleartext
  header is protected only by Post's classical encryption: someone who records the
  traffic and later breaks X25519 learns which session, policy, sender and recipient each
  frame belongs to, and its number, but not what it carries.
- No forward secrecy: the KEM key of a card decrypts every frame ever sent to it, and the
  mailbox key every Post Envelope still held. Whoever later copies an identity file can
  read all recorded traffic to it. Rotating, signed epoch keys are the next step
  (DESIGN-NOTES.md, "Forward secrecy").
- Contact Mailboxes do not rotate. A server sees how many Envelopes of which size class a
  mailbox gets, and when, though not who sends or fetches them.
- Identities and their KEM keys cannot be rotated or revoked; a lost one needs a new
  wallet.
- A policy cannot be extended with more keys, because devtool cannot do that yet.
- A server can withhold the last messages of a sender without a trace in the gaps.

Storage limits, so that no cosigner can grow another's state without bound:

| What | Limit |
|---|---|
| A KeyBatch or PolicyProposal | 131072 bytes |
| A PCZT in a PcztProposal or SignedCopy | 524288 bytes |
| Any message | 1048576 bytes |
| Incomplete messages per sender | 4 |
| Proposals per sender | 16 |
| SignedCopies per sender | 64 |
| Status messages per sender | 64 |
| Bytes of proposals, copies and incomplete messages per sender | 4194304 |
| The same, with outgoing frames, per wallet | 33554432 |
| The saved state of a wallet | 100663296 bytes |
| Message numbers held above the contiguous ones, per sender | 4096 |

A message over a limit is rejected, with an error that names its sender and the limit.
