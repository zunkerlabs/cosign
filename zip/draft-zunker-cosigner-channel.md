    ZIP: Unassigned
    Title: Authenticated Cosigner Channel for ZIP 48 Threshold Wallets
    Owners: Jatin Sahijwani <jatinsahijwani2151@gmail.com>
    Status: Draft
    Category: Informational
    Created: 2026-12-19
    License: MIT
    Discussions-To: <https://forum.zcashcommunity.com/t/draft-zip-authenticated-cosigner-channel-for-zip-48-threshold-wallets/60317>


# Terminology

The key words "MUST", "MUST NOT", "SHOULD", "SHOULD NOT" and "MAY" in this
document are to be interpreted as described in BCP 14 [^BCP14] when, and only
when, they appear in all capitals.

The terms "Mainnet" and "Testnet" in this document are to be interpreted as
defined in the Zcash protocol specification [^protocol-networks].

The terms "cosigner", "key batch", "PQ wallet policy" and "threshold body" are
to be interpreted as defined in ZIP 48 Revision 1 [^zip-0048].

The terms below are to be interpreted as follows:

Identity
:   A cosigner's long-term channel keys: a signing key, a KEM key and,
    depending on the transport, a transport key. None of them is a wallet key,
    and none of them can spend.

Card
:   The public half of an identity, which a cosigner gives to the others.

Fingerprint
:   A 32-byte hash of a card's signing key. People compare it out of band,
    once.

Transport address
:   Opaque bytes that tell a transport where to deliver sealed frames to a
    cosigner.

Coordinator
:   The cosigner that sends the policy. It has no other privilege.

Session
:   One setup of one wallet. A 32-byte session identifier binds every message
    to it.

Frame
:   The signed unit of this protocol. A message is carried by one or more
    frames.

Sealed frame
:   A frame encrypted to its recipient. It is the only thing a transport
    carries.

Transport
:   Any system that delivers an opaque byte string to a recipient address.

Relay
:   A server of the transport that stores or forwards sealed frames.


# Abstract

ZIP 48 Revision 1 specifies post-quantum $k$-of-$n$ threshold wallets. It
requires each cosigner to send its key batch over a channel that
authenticates the sender. It does not specify such a channel.

This ZIP describes one. Each cosigner has a long-term identity, which the
others verify once by comparing the fingerprint of its signing key out of
band. Every message is
signed with a hybrid ML-DSA-65 and Ed25519 signature (RFC 10073), and
encrypted to its recipient with the hybrid X-Wing KEM (X25519 and
ML-KEM-768). Both stay secure while either of their components does.

On top of that channel, the ZIP specifies a setup protocol. Every cosigner
builds the policy itself and signs an acknowledgement of the policy hash and
of every key batch. A second round, Ready, makes all honest cosigners agree
before any address is shown. A cosigner that signs two contradicting
statements can be proven to have done so, to every other cosigner.

The channel is transport-agnostic. It needs only a way to deliver opaque byte
strings. Zunker Post over Tor is described as one example transport.

A relay learns which transport address receives how many sealed frames, of what size,
and when. It learns no wallet, policy, sender or content. There is no forward
secrecy yet.


# Motivation

ZIP 48 Revision 1 [^zip-0048] says that a cosigner MUST send its batch to the
other cosigners over a channel that authenticates it as the sender. It also
says that a wallet MUST establish the authenticity of each other cosigner's
batch independently, also when the batch arrives inside a policy that a
coordinator assembled. A batch replaced in transit would let an attacker put
its own keys in place of a cosigner's. The attacker would then control the
funds.

ZIP 48 leaves the channel unspecified. It gives a meeting in person and a
verified end-to-end-encrypted group as examples. In practice, organizations
such as the ZIP 1016 Key-Holder Organizations [^zip-1016] use group chats.
Those authenticate the sender to the user, but not to the wallet. Nothing
binds a key batch to its sender in a way that the wallet software can check.

Three more problems remain even with an authenticated channel:

* **Agreement.** Each cosigner can check that a policy contains its own keys.
  It cannot see whether the others hold the same policy. One cosigner can send
  different statements to different people. Then one honest cosigner shows an
  address and receives funds, and another never signs. The funds are held to
  ransom.
* **Long-term confidentiality.** Key batches, policies and PCZTs reveal the
  structure of a treasury. Threshold wallets hold funds for years. A channel
  that a future quantum computer can read, or forge, does not match the
  post-quantum outputs it is used to set up.
* **Interoperability.** Without a common format, cosigners must all use the
  same software.

This ZIP specifies messages, encryption and an agreement protocol that solve
these problems, independently of any one transport or implementation.


# Requirements

* Every key batch, policy acknowledgement and PCZT that a wallet accepts was
  signed by the cosigner it is attributed to, and the wallet can check that.
* The channel does not rely on the transport for authentication, integrity,
  order, freshness, delivery or confidentiality.
* Authentication and confidentiality hold if either a classical or a
  post-quantum component of each hybrid scheme holds.
* A relay learns nothing that names a wallet, a policy, a sender, a message
  number or a message type.
* No honest cosigner shows an address of a policy unless every honest
  cosigner has recorded that policy and will sign with it.
* A cosigner that signs two contradicting statements can be proven to have
  done so, to anyone who holds the cards.
* A replayed or reordered message is detected and has no effect.
* No cosigner can make another store an unbounded amount of data.
* People compare one fingerprint per cosigner, once. Later key changes need
  no new comparison.


# Non-requirements

* Forward secrecy. It is planned for a later version (see [Versioning]).
* Hiding from a relay which transport address receives traffic, or how much.
* Rotation or revocation of identities.
* Guaranteed delivery. A relay can withhold messages. The protocol detects
  gaps, but cannot force delivery.
* Mainnet use. The reference implementation supports Testnet and regtest
  only.


# Specification

## Notation

All integers are unsigned and little-endian. $x[n]$ means that $x$ has
exactly $n$ bytes. $\mathsf{len}(x)[1]$ is the length of $x$ in bytes, as one
byte. $\|$ is concatenation.

$H_p(x)$ is unkeyed BLAKE2b [^RFC7693] with a 32-byte output and the 16-byte
personalization $p$.

Strings in double quotes are ASCII, with no terminator.

Hexadecimal is lowercase. A 32-byte value displayed in hexadecimal starts
with its first byte.

## Constants

| Name | Value | Meaning |
|------|-------|---------|
| `VERSION` | 3 | The wire version |
| `SIG_LEN` | 3373 | A composite signature |
| `SIGNING_KEY_LEN` | 1984 | A composite public key |
| `KEM_KEY_LEN` | 1216 | An X-Wing public key |
| `KEM_CT_LEN` | 1120 | An X-Wing ciphertext |
| `HEADER_LEN` | 191 | The fixed fields of a frame |
| `OVERHEAD` | 1141 | What encryption adds to a frame |
| `MAX_SEALED` | 262100 | The largest sealed frame |
| `MAX_FRAME` | 260959 | `MAX_SEALED - OVERHEAD` |
| `CHUNK_LEN` | 257395 | `MAX_FRAME - HEADER_LEN - SIG_LEN` |
| `MAX_PAYLOAD` | 1048576 | The largest message payload |

## Labels

Every hash and signature in this protocol has its own label.

| Label | Kind | Used for |
|-------|------|----------|
| `"ZCSG"` | magic | A signed frame |
| `"ZCSE"` | magic | A sealed frame |
| `"ZCosignIdentity3"` | BLAKE2b personalization | `fingerprint` |
| `"ZCosignKemKey__3"` | BLAKE2b personalization | `kem_key_hash` |
| `"ZCosignSession_3"` | BLAKE2b personalization | `session` |
| `"ZCosignPayload_1"` | BLAKE2b personalization | `payload_hash` |
| `"ZCosignKemBind_3"` | BLAKE2b personalization | HKDF salt |
| `"ZCosignKeyBatch1"` | BLAKE2b personalization | `batch_digest` |
| `"ZCosignProposal1"` | BLAKE2b personalization | `proposal_id` |
| `"ZCosignAckList_3"` | BLAKE2b personalization | Ready `transcript` |
| `"ZcashZIP48Policy"` | BLAKE2b personalization | `policy_hash` (ZIP 48) |
| `"zunker-cosign/v3/card"` | signature context | Card statement |
| `"zunker-cosign/v3/frame"` | signature context | Frame |
| `"zunker-cosign/v3/policy-ack"` | signature context | PolicyAck |
| `"zunker-cosign/v3/ready"` | signature context | Ready |
| `"zunker-cosign/v3/frame-key"` | HKDF info prefix | Frame key and nonce |

`"ZCosignKemKey__3"` has two underscores.

An implementation MUST NOT use these labels for any other purpose, except
`"ZcashZIP48Policy"`, which is ZIP 48's.

## Networks

The network byte is ZIP 48's network value: 1 for Testnet and for regtest.
0 is Mainnet, which this version does not support. An implementation MUST
reject any value but 1.

## Hybrid signatures

Signatures use `id-MLDSA65-Ed25519-SHA512`, the composite of ML-DSA-65
[^FIPS204] and Ed25519 [^RFC8032] specified in RFC 10073 [^RFC10073].

* A public key is `mldsa_pk[1952] || ed25519_pk[32]`, 1984 bytes.
* A secret key is `mldsa_seed[32] || ed25519_sk[32]`, 64 bytes.
* A signature is `mldsa_sig[3309] || ed25519_sig[64]`, 3373 bytes.

To sign a message $M$ under a context $\mathit{ctx}$ of at most 255 bytes, a
signer forms

```
M' = "CompositeAlgorithmSignatures2025" || "COMPSIG-MLDSA65-Ed25519-SHA512"
     || len(ctx)[1] || ctx || SHA-512(M)
```

It signs $M'$ with ML-DSA-65, using `"COMPSIG-MLDSA65-Ed25519-SHA512"` as the
ML-DSA context, and with Ed25519. The ML-DSA signature SHOULD be hedged with
fresh randomness.

A verifier MUST accept a signature only if both components verify.
Ed25519 verification MUST be strict: it rejects non-canonical encodings and
public keys of small order. A verifier MUST reject a public key whose Ed25519
half is of small order.

Signatures are randomized. No rule of this protocol compares two signatures
for equality.

## Identities and cards

### Keys

An identity has three keys, generated for this purpose alone:

* A **signing key** of the composite scheme above.
* A **KEM key** for X-Wing [^xwing]: a 32-byte seed. Its public key is
  `pk_M[1184] || pk_X[32]`, the ML-KEM-768 [^FIPS203] and X25519 halves.
* A **transport key**, if the transport needs one. It gives the cosigner a
  *transport address*: 1 to 1024 bytes, opaque to this protocol, where others
  deliver sealed frames to it. It is used to receive only.

### Card

A card is a JSON object with exactly these fields:

| Field | Type | Value |
|-------|------|-------|
| `format` | string | `"zunker-cosign-card-2"` |
| `name` | string | The cosigner's name |
| `signing_key` | string | The signing public key, 1984 bytes in hexadecimal |
| `transport_address` | string | The transport address, in hexadecimal |
| `kem_key` | string | The KEM public key, 1216 bytes in hexadecimal |
| `kem_epoch` | integer | The KEM key's epoch, an unsigned 32-bit integer; MUST be 0 in this version |
| `kem_not_after` | integer | The last Unix time, in seconds, at which frames may be encrypted to the KEM key; an unsigned 64-bit integer |
| `signature` | string | The card statement's signature, 3373 bytes in hexadecimal |

`format` is `"zunker-cosign-card-3"`. A reader MUST reject a card with
unknown fields, and a card whose `format` differs.

A name is 1 to 32 characters from `A-Z`, `a-z`, `0-9`, `.`, `_`, `-` and
space. It starts with a letter or a digit, and does not end with a space. It
is a display label. The card's signature covers it; the fingerprint does not.
A wallet name follows the same rules.

### Fingerprint

```
fingerprint = H_"ZCosignIdentity3"(signing_key[1984])
```

A fingerprint is displayed as eight groups of eight hexadecimal characters,
separated by `-`.

A wallet MUST NOT use a card until its user has compared the card's
fingerprint, in full, with one that the cosigner gave over a channel where
the two recognize each other. A wallet MUST NOT compare a shortened
fingerprint.

### Card statement

```
kem_key_hash   = H_"ZCosignKemKey__3"(kem_key[1216])
card_statement = fingerprint || len(name)[1] || name
                 || len(transport_address)[2] || transport_address
                 || kem_key_hash || kem_epoch[4] || kem_not_after[8]
signature      = Sign(signing_key, "zunker-cosign/v3/card", card_statement)
```

`name` is the name's ASCII bytes. A new identity signs its card with KEM
epoch 0 and an expiry two years (63072000 seconds) after its creation.

Wherever it reads or creates a card, an implementation MUST reject it if:

* `signing_key` is not a valid composite public key;
* `signature` does not verify over `card_statement`;
* `kem_epoch` is not 0, with an error that says so;
* the transport address is empty or longer than 1024 bytes;
* `kem_key` is not 1216 bytes;
* the ML-KEM half fails the encapsulation key check of FIPS 203, section 7.2:
  some 12-bit coefficient of $\hat{t}$ is not below $q = 3329$;
* every coefficient of $\hat{t}$ is zero;
* the X25519 half is of small order: its X25519 shared secret with a fixed
  secret scalar is all zero.

A sender MUST NOT encrypt to a KEM key after its `kem_not_after`.

A transport MAY put further rules on transport addresses. The example
transport requires a Testnet Unified Address with an Orchard receiver.

## Session

Out of band, over a channel where they recognize each other, the cosigners
agree once on: their fingerprints; and for each wallet, its name, network,
$k$, $n$, number of keys per cosigner, the coordinator, and a 16-byte *join
code* that the coordinator draws at random. The join code is not secret.

A wallet has $2 \leq n \leq 20$ cosigners, $1 \leq k \leq n$, and 1 to 100
keys per cosigner. The names, signing keys, transport addresses and KEM keys
of its cosigners MUST be pairwise distinct. The coordinator MUST be one of
them.

The *roster order* is the order of the fingerprints, sorted as byte strings.

```
session = H_"ZCosignSession_3"(network[1] || len(name)[1] || name || k[1] || n[1] || keys[4]
            || fingerprint_1 || ... || fingerprint_n || coordinator_fingerprint || code[16])
```

* `network` is 1 (see [Networks]).
* `name` is the wallet's name.
* The fingerprints are in roster order.

Nothing of the transport or of the implementation is in the session. An
implementation MAY add its own requirements, such as a pinned build of its
wallet tool, as an implementation-defined binding. Such a binding is local,
and this ZIP does not require one.

Each cosigner MUST compute `session` from what its own user stated. Cosigners
who disagree on anything in it are in different sessions, and reject each
other's frames.

## Frame encoding

A frame is:

```
offset  size
     0     4  magic         "ZCSG"
     4     1  version       3
     5     1  kind          (see Message types)
     6     1  network       1
     7    32  session
    39    32  policy        the policy hash, or 32 zero bytes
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

The signature is by the sender's signing key, over every byte before it,
with the context `"zunker-cosign/v3/frame"`.

A sender MUST sign every frame separately for each recipient. A frame names
its sender, and is valid under the sender's card alone. Anyone with the cards
can check a frame addressed to someone else.

### Chunks

A payload has 1 to `MAX_PAYLOAD` bytes. It is split into
$\mathit{count} = \lceil \mathit{total} / \mathtt{CHUNK\_LEN} \rceil$ chunks.
Chunk $i$ is bytes $i \cdot \mathtt{CHUNK\_LEN}$ up to
$(i+1) \cdot \mathtt{CHUNK\_LEN}$ of the payload, or up to its end. Every
chunk but the last has `CHUNK_LEN` bytes. A receiver MUST reject any other
split.

The frames of one message differ only in `index`, `chunk` and `signature`.

A frame is valid only if $\mathit{seq} \geq 1$,
$1 \leq \mathit{total} \leq \mathtt{MAX\_PAYLOAD}$, `count` is as above,
$\mathit{index} < \mathit{count}$, the chunk has the length above, and the
frame has at most `MAX_FRAME` bytes. There is exactly one encoding of each
frame.

### Sequence numbers

`seq` counts the messages from one sender to one recipient in one session,
from 1. A sender MUST store the frames of a message before it sends any of
them, so that it never signs two messages with one number. To send a message
again, a sender MUST send the same frames.

## X-Wing encryption

Every frame is signed first, then encrypted to its recipient alone. A sender
MUST use a fresh X-Wing encapsulation for each frame, and for each time the
frame is sent.

A sealed frame is:

```
offset  size
     0     4  magic   "ZCSE"
     4     1  version 3
     5  1120  ct      X-Wing ciphertext, ct_M[1088] || ct_X[32]
  1125     -  sealed  ChaCha20-Poly1305 of the frame, with its 16-byte tag
```

Nothing else is in clear. The key is derived as follows:

```
(ct, ss)     = XWing.Encaps(kem_key of the recipient's card)
bound        = "ZCSE" || 3[1] || network[1] || recipient_fingerprint[32] || kem_key_hash[32]
salt         = H_"ZCosignKemBind_3"(ct[1120])
info         = "zunker-cosign/v3/frame-key" || bound
key || nonce = HKDF-SHA-256(salt, ss, info, 44)       key 32 bytes, nonce 12 bytes
sealed       = ChaCha20-Poly1305(key, nonce, aad = "ZCSE" || 3[1] || ct, frame)
```

HKDF is as in RFC 5869 [^RFC5869], and ChaCha20-Poly1305 as in RFC 8439
[^RFC8439]. `network` is the network of the frame's wallet. `kem_key_hash` is
that of the recipient's KEM key. An implementation MUST reject a `ct` or a
KEM key of another length before it hashes anything.

A receiver:

1. rejects a payload that starts with `"ZCSG"`, an unencrypted frame. If its
   version byte is 1 or 2, the error SHOULD name that version; otherwise the
   payload is malformed. It rejects a payload that starts with `"ZCSE"` and
   whose version byte is not 3 as malformed, since no other version exists;
2. rejects a payload of 1141 bytes or fewer, or of more than `MAX_SEALED`;
3. decapsulates `ct` with its own KEM key, derives the key and nonce from its
   own network, fingerprint and KEM key, and rejects the payload if the tag
   does not verify;
4. rejects the frame inside if it does not parse, or if `bound`, computed from
   the frame's signed version, network and recipient and the receiver's own
   `kem_key_hash`, differs from the `bound` it derived the key with.

The wallet, policy, sender, sequence number and chunk come only from the
signed header, after decryption. The frame then goes through the rules of
[Receiving].

## Message types

Every message goes to every other cosigner.

| Kind | Name | `policy` field | Payload |
|------|------|----------------|---------|
| 1 | KeyBatch | zero | the key batch |
| 2 | PolicyProposal | hash of the payload | the policy |
| 3 | PolicyAck | the policy hash | `policy_hash[32] \|\| batch_digest_1[32] \|\| ... \|\| batch_digest_n[32] \|\| ack_signature[3373]` |
| 4 | PcztProposal | the policy hash | the PCZT [^zip-0374] |
| 5 | SignedCopy | the policy hash | `proposal_id[32] \|\| PCZT` |
| 6 | Status | the policy hash | `code[1] \|\| proposal_id[32] \|\| txid[32] \|\| text` |
| 7 | Ready | the policy hash | `policy_hash[32] \|\| ack_1 \|\| ... \|\| ack_n \|\| ready_signature[3373]` |
| 8 | Refuse | the policy hash, or zero | `reason[1] \|\| accused[32] \|\| count[1] \|\| (type[1] \|\| length[4] \|\| body) * count` |

A receiver MUST reject a KeyBatch whose `policy` field is not zero, and a
message of kinds 2 to 7 whose `policy` field is zero.

### Hashes

```
policy_hash  = H_"ZcashZIP48Policy"(Z48P encoding of the policy)
batch_digest = H_"ZCosignKeyBatch1"(key batch)
proposal_id  = H_"ZCosignProposal1"(PCZT)
```

`policy_hash` is ZIP 48's Wallet policy hash [^zip-0048], over the policy's
complete `Z48P` encoding. Key batches, policies and PCZTs are carried as
opaque byte strings, exactly as they were sent. `batch_digest` and
`proposal_id` hash those bytes. An implementation whose wallet tool writes
another encoding of the same policy MUST compute `policy_hash` over the `Z48P`
encoding of that policy (see [Open issues]). A receiver MUST reject a
PolicyProposal whose policy has no `Z48P` encoding.

### KeyBatch

The payload is a ZIP 48 key batch. This protocol puts no rule on its
content. The wallet implementation validates it, as ZIP 48 requires.

### PolicyProposal

Only the coordinator sends it. A receiver MUST reject a PolicyProposal from
any other cosigner, and one whose `policy` field is not `policy_hash` of its
payload.

### PolicyAck

`batch_digest_i` is the digest of the key batch of cosigner $i$, in roster
order. The signature is:

```
ack_signature = Sign(signing_key, "zunker-cosign/v3/policy-ack",
                     session || policy_hash || batch_digest_1 || ... || batch_digest_n)
```

It names no recipient. It can be kept and shown to others. A receiver MUST
reject a PolicyAck whose `policy_hash` differs from its `policy` field.

### Ready

Each `ack_i` is the PolicyAck payload of cosigner $i$, in roster order, each
of $32 + 32n + 3373$ bytes, all with this `policy_hash`.

```
transcript      = H_"ZCosignAckList_3"(session || policy_hash
                    || fingerprint_1 || policy_hash_1 || batch_digests_1
                    || ... || fingerprint_n || policy_hash_n || batch_digests_n)
ready_signature = Sign(signing_key, "zunker-cosign/v3/ready",
                       session || policy_hash || transcript)
```

`policy_hash_i` and `batch_digests_i` are the fields of `ack_i`. The
transcript leaves out the acknowledgement signatures, because they are
randomized. A receiver MUST check every acknowledgement under its cosigner's
card, and the Ready signature under the sender's card.

### PcztProposal and SignedCopy

A PCZT has at most 524288 bytes. A SignedCopy carries the sender's signatures
on the proposal `proposal_id`. Its PCZT MUST NOT be empty. A receiver MUST
reject a second SignedCopy from one sender for one proposal.

### Status

The only code is 3, *broadcast*: the sender submitted the transaction of
`proposal_id`, whose ID is `txid` in display order. `text` is at most 200
bytes of printable ASCII (`0x20` to `0x7e`). A receiver MUST reject a Status
whose `policy` field is not its policy, or that names a proposal it does not
hold. A Status is a claim of its sender. No rule depends on it.

### Refuse

`accused` is a fingerprint of the roster, or 32 zero bytes. It is non-zero
exactly for the reasons that name a cosigner.

| Reason | Name | Accuses |
|--------|------|---------|
| 1 | Equivocation: `accused` signed two contradicting statements | yes |
| 2 | PolicyMismatch: the coordinator's policy is not the policy of the batches | no |
| 3 | AckMismatch: `accused` acknowledged other batches or another policy | yes |
| 4 | InvalidBatch: the wallet implementation rejected the key batch of `accused` | yes |
| 5 | BatchesUnusable: the policy tool makes no policy of the batches | no |
| 6 | OwnKeysMissing: the sender's own keys are not in the policy | no |
| 7 | DevtoolDisagrees: the wallet implementation reads another policy or threshold | no |

A sender SHOULD set the `policy` field of a Refuse to zero. A refusal often
concerns a policy that its receiver does not hold, and its evidence is bound
to the session. A receiver that holds a policy MUST reject a Refuse whose
`policy` field is neither zero nor that policy. A receiver with no policy yet
cannot compare, and treats the field as it does for a PcztProposal.

A Refuse carries at most 8 pieces of evidence. Each piece is
`type[1] || length[4] || body`, with these types:

| Type | Body |
|------|------|
| 1 | `fingerprint[32] \|\| PolicyAck payload` |
| 2 | `fingerprint[32] \|\| Ready payload` |
| 3 | A whole frame of a KeyBatch or PolicyProposal of this session, as its sender signed it, to any recipient |

A receiver MUST check every piece under the cards of the session, and MUST
reject the whole Refuse if one piece fails. A type 3 frame MUST be the only
frame of its message, and its chunk MUST hash to its `payload_hash`. No free
text is sent.

### Size limits

A receiver MUST reject a frame whose `total` exceeds the limit of its kind:

| Kind | Largest payload |
|------|-----------------|
| KeyBatch, PolicyProposal | 131072 |
| PolicyAck | $32 + 32n + 3373$ |
| Ready | $32 + n(32 + 32n + 3373) + 3373$ |
| PcztProposal | 524288 |
| SignedCopy | $32 + 524288$ |
| Status | 265 |
| Refuse | 1048576 |

A KeyBatch or PolicyProposal is therefore always one frame.

A receiver SHOULD also bound what each sender can make it store. The
reference implementation holds per sender at most 4 incomplete messages, 16
proposals, 64 SignedCopies, 64 Status messages, 4194304 bytes of proposals,
copies and incomplete messages, and 4096 message numbers above the contiguous
ones. Per wallet it holds at most 33554432 bytes, outgoing frames included.

## Receiving

A receiver MUST accept a frame only if, in this order:

0. it was decrypted as in [X-Wing encryption];
1. it has exactly the form of [Frame encoding];
2. `network` and `session` are the wallet's;
3. `sender` is another cosigner of the roster, and the signature is valid
   under its card;
4. `recipient` is the receiver;
5. the setup was not refused, or the frame is a Refuse;
6. `total` is within the limit of its kind;
7. the replay rules below accept it;
8. a new message fits in the receiver's storage limits;
9. when all chunks have arrived, they hash to `payload_hash`;
10. the payload decodes, with no bytes left over, and its `policy` field
    follows [Message types]. This applies to every payload that this protocol
    defines: PolicyAck, Ready, Refuse, Status, and the `proposal_id` of a
    SignedCopy. Key batches, policies and PCZTs are ZIP 48 and ZIP 374
    objects. The wallet implementation validates them.

A rejected frame MUST NOT change any other state. The one exception is that
its signed content may be evidence of equivocation.

A receiver that has no policy yet keeps PcztProposals, SignedCopies and Ready
statements. It drops those bound to another policy once it has one.

## Replay rules

* A receiver MUST reject a frame whose `seq` it has already completed, and a
  frame whose `index` it already holds for that `seq`.
* The same content again is a *replay*. Other content under a used number is
  a *reused number*. Both are rejected.
* All frames of one `seq` MUST agree on `kind`, `policy`, `created`, `total`
  and `payload_hash`. A frame that does not is a reused number.
* A receiver MAY forget numbers below the highest number up to which all
  messages arrived, and reject anything below it as a replay.
* Messages need not arrive in order. A receiver SHOULD show its user the
  numbers that are missing.

`created` is never used for freshness.

## Setup: the PolicyAck and Ready rounds

Each cosigner:

1. Makes its key batch and sends it to all. It keeps the first batch of each
   other cosigner.
2. With all $n$ batches, builds the policy itself, from its own $k$ and name
   and the batches in roster order. The coordinator sends its result as the
   PolicyProposal. Every other cosigner MUST compare the PolicyProposal with
   its own result, byte for byte.
3. Checks that its own keys are in the policy, and that the policy tool reads
   the same policy hash, $k$ and $n$. Then it sends its PolicyAck.
4. With a PolicyAck of every cosigner, its own included, each with this
   policy hash and exactly the batch digests that it computed itself, records
   the policy, and sends its Ready statement over those $n$
   acknowledgements.
5. Holds a Ready statement of every cosigner, its own included, with this
   policy hash and the same transcript as its own. Only now is the setup
   *complete*.

A wallet MUST NOT use the policy before these steps:

| Use | Needs |
|-----|-------|
| Sign a proposal, finalize a transaction | Step 4 complete |
| Propose a transaction | Step 5 complete |
| Show an address | Step 5 complete, no cosigner caught equivocating, no cosigner refused |

On every such use, a wallet SHOULD check all $n$ acknowledgement signatures
again.

### Refusing

Before it sends its Ready statement, a cosigner MUST refuse the setup for
good if step 2 or 3 fails, if a PolicyAck differs from its own, if a key batch
is invalid, or if it catches a cosigner equivocating. It then sends a Refuse
with evidence: the signed messages that made it refuse. The cosigners start
again with a new join code.

After it sent its Ready statement, a cosigner MUST NOT refuse. Others may hold
$n$ Ready statements, and funds may be in the wallet. It still catches and
announces equivocation, and stops showing addresses, but it keeps signing, so
that funds can always leave the wallet.

## Equivocation evidence

A cosigner $X$ is *caught* when a receiver holds two statements that $X$
signed in this session, and that cannot both be honest:

* two PolicyAcks with different policy hashes or different batch digests;
* two KeyBatch frames, or two PolicyProposal frames, with different payloads;
* a KeyBatch frame whose digest is not the digest for $X$ in a PolicyAck of
  $X$;
* a PolicyProposal frame whose hash is not the policy hash of a PolicyAck of
  $X$.

Acknowledgements inside a Ready statement count as statements of their
signers.

On catching $X$, a cosigner sends a Refuse (Equivocation, $X$) with the two
statements, once. A receiver checks them, then holds them itself, so it
catches $X$ too.

A PolicyAck that differs from one's own is not yet proof. Either its signer
lied, or the owner of a batch sent different batches to different cosigners.
A Refuse (AckMismatch) therefore carries that PolicyAck, the disputed batch
frames as they arrived, and their owners' PolicyAcks. Whoever holds the other
half of the contradiction then catches the cheater and announces it.

## Spending

1. Any cosigner whose setup is complete makes a PCZT and sends it as a
   PcztProposal.
2. A cosigner that agrees signs the coins of its stored policy, and sends the
   result to all as a SignedCopy.
3. Anyone with $k$ SignedCopies merges them with the original proposal,
   finalizes, submits, and sends a Status.

A SignedCopy proves who sent it, not that the signatures inside are valid.
Step 3 checks that.

## Transport requirements

A transport MUST deliver opaque byte strings of up to `MAX_SEALED` bytes to a
transport address. Nothing else is required of it. It need not authenticate
senders, keep order, prevent replays, or guarantee delivery.

A sender SHOULD keep every frame until the recipient has shown, by a message
it signed, that it holds it.

A receiver SHOULD hold frames of a session it has not joined only if a
cosigner whose card it already has signed them, and only up to a fixed
number per sender and per session. The reference implementation holds 64 per
sender and 256 per session. A sealed frame bound to another network byte
fails to decrypt, and is dropped.

### Example transport: Zunker Post over Tor

In the reference implementation, each sealed frame is the payload of one
Zunker Post Envelope, with payload type `0x5A43` (provisional) and an expiry
of 30 days. It is sent as a first Envelope to the Contact Mailbox of the
recipient's transport address, which is a Testnet Unified Address with an
Orchard receiver, as ASCII bytes. Post encrypts it once more, end to end to that address,
with classical key agreement. It pads it to 2048, 32768 or 262144 bytes, and
carries it over a Tor circuit of its own. `MAX_SEALED` is the largest Post
payload: the 262144-byte size class minus its 44-byte header.

## Versioning

`VERSION` is in every frame and every sealed frame, and the labels carry it.
A receiver MUST reject frames of any other version. It SHOULD say which
version arrived, so that its user knows that a cosigner must update.

Cards and identity files of version 2 used the formats
`zunker-cosign-card-1` and `zunker-cosign-identity-1`. An implementation of
this version MUST reject them.

A later version is expected to add forward secrecy with signed epoch KEM keys.
A card's `kem_epoch` and `kem_not_after` exist for that. The fingerprint will
not change.


# Rationale

## Why sign, then encrypt

The signature covers the recipient. A recipient that decrypts a frame cannot
pass it to another cosigner as if it were addressed there: the signed header
still names the first recipient. Signing first also lets a frame be shown as
evidence to others, without its encryption.

## Why the fingerprint covers the signing key alone

People compare a fingerprint once. Forward secrecy needs KEM keys that change
often, and a transport address may change too. If the fingerprint covered
either, every change would need a new comparison, and in practice nobody
would make it. The identity signs everything else on its card instead: the
name, the transport address, and the KEM key with an epoch and an expiry.

## Why the session holds nothing of the transport or the implementation

Two independent implementations, or one implementation over two transports,
can then share a session. Differences between wallet tools surface later, as
a refusal with evidence, instead of as silence.

## Why hybrid schemes

Threshold wallets hold funds for years. ML-DSA and ML-KEM are new, and their
implementations are young. Ed25519 and X25519 are well studied but fall to a
quantum computer. A hybrid holds while either component holds. Both hybrids
used here are specified by others (RFC 10073 and the X-Wing draft), so this
ZIP invents no combiner.

## Why ZIP 48 objects are opaque

The channel authenticates who sent a key batch or a policy. ZIP 48 already
says how a wallet validates them. Validating them twice, in two places that
could disagree, adds no security. The policy hash is the one exception,
because acknowledgements sign it.

## Why not Bonsai for the channel

Bonsai [^zip-0274] keys are wallet keys, derived from the wallet seed. Channel
keys must be separate from wallet keys, so that a compromised channel identity
cannot spend. Bonsai signatures are also tuned for on-chain use and a signing
budget. Channel messages are signed often and need no budget.

## Why a Ready round

Step 4 makes each cosigner wait for $n$ acknowledgements. It does not make
the honest cosigners agree with each other: a cheater can send different
acknowledgements to different people. Without Ready, one honest cosigner
shows an address while another refuses. The Ready round means that a cosigner
with $n$ Ready statements knows every honest cosigner recorded the policy and
will sign.

## Why acknowledgements over the same channel

ZIP 48 recommends comparing the policy hash over a channel separate from the
one that carried the batches. Here every batch and every acknowledgement is
signed by its owner, under a card whose fingerprint was compared out of band.
That out-of-band comparison is the separate channel. Users can still compare
the policy hash.

## Why fixed reasons and no text in Refuse

Free text from a peer could mislead a user or drive a terminal. Fixed reasons
with signed evidence say only what can be checked.

## Why each cosigner builds the policy itself

Comparing byte for byte with one's own result needs no trust in the
coordinator. It also meets the ZIP 48 rule that each batch is authenticated
independently.


# Security Considerations

## Threat model

The adversary controls every relay and the network. It can read, drop, delay,
reorder, replay and inject sealed frames. It may also control up to $n - 1$
cosigners, and it may later have a quantum computer.

The protocol assumes that:

* each user compared every fingerprint correctly, out of band;
* each cosigner's device and identity file are not compromised;
* at least one component of each hybrid scheme is secure;
* the policy tool (zcash-devtool) builds and checks policies correctly.

Under these assumptions, an honest cosigner accepts only messages that their
senders signed for this session, and shows no address unless every honest
cosigner will sign. A dishonest cosigner can stop a setup, but not split the
honest ones.

## What a relay learns

A relay sees which transport address receives sealed frames, how many, of
what size, and when. With the example transport, Post's padding hides exact
sizes, and Tor hides network addresses. A relay sees no wallet, policy,
sender, sequence number, message type or content. All of these are inside
the post-quantum encryption.

A relay can withhold messages. The last messages of a sender can be withheld
without a visible gap.

## No forward secrecy yet

The KEM key of a card decrypts every frame ever sent to it. Whoever later
copies an identity file can read all recorded traffic to that identity,
including setups and spends. Identity files should be protected at rest.

## Unaudited dependencies

The reference implementation uses RustCrypto's `ml-dsa` 0.1.3, `x-wing`
0.1.1 and `ml-kem` 0.3.8. None of them has been independently audited. They
pass the NIST ACVP vectors, the RFC 10073 vectors and the X-Wing draft
vectors. `x-wing`'s deterministic encapsulation is outside its semver promise,
so the crate is pinned exactly. The protocol itself has not been reviewed.

## Cards under one fingerprint

A cosigner can sign two cards, with different names, transport addresses or
KEM keys, and give them to different people. This misleads only about that
cosigner: its displayed name, where its own messages go, and who can read
messages to it. Every message is still signed under the one compared key.

## Other limits

* Identities and KEM keys cannot be rotated or revoked. A lost identity needs
  a new wallet.
* A KEM key lapses at its `kem_not_after`. The identity then needs a new card,
  and its wallets a new setup.
* A Status is only a claim of its sender.


# Privacy Implications

* Each cosigner's transport address is fixed. A relay can link all traffic to
  it, across wallets.
* A card links a cosigner's name, signing key and transport address. Anyone
  who obtains a card can recognize that cosigner's identity in another wallet,
  by its fingerprint alone.
* Anyone with the cards can check a frame or an acknowledgement. Evidence in
  a Refuse shows other cosigners what one cosigner signed. This is intended.
* The channel carries key batches and policies, which have the privacy
  implications that ZIP 48 describes. They are encrypted end to end.
* Timing and volume of traffic can reveal when a setup or a spend happens.


# Reference implementation

Zunker Cosign: <https://github.com/zunkerlabs/cosign>

It implements wire version 3 in Rust, on Testnet and regtest only. Its
`SPEC.md` is the source of this ZIP's byte layouts.


# Test Vectors

The reference implementation's repository has these known-answer vectors in
`tests/vectors/`:

| File | Covers |
|------|--------|
| `rfc10073-mldsa65-ed25519.json` | Composite signatures, from RFC 10073 |
| `nist-acvp-mldsa65.json` | ML-DSA-65 key generation and verification |
| `nist-acvp-mlkem768.json` | ML-KEM-768 |
| `xwing-draft.json` | X-Wing, from the draft |
| `cosign-frame-key.json` | The layer above X-Wing: salt, info, HKDF output and a sealed frame |
| `cosign-encoding.json` | Labels, fingerprints, card statements, session, the `ZPQM` to `Z48P` re-encoding and ZIP 48 policy hash, frames, chunk splits and every message encoding |

`cosign-frame-key.json` and `cosign-encoding.json` were computed by
independent Python implementations (`cosign-frame-key.py` and
`cosign-encoding.py`). `cosign-encoding.json` is computed from the public
cards of two test-only identities in `cosign-encoding-inputs.json`.
Signatures are randomized, so it gives the exact bytes that each signature
covers, with its context.

Selected values from `cosign-encoding.json`:

```
Alice fingerprint  15db78e2976f043f03cf4c76f96b8feb5a67b010a3439b9551933c215f5df5f0
Bob fingerprint    9fe50734773e6f3bd7c00bcaceafc93a3ed4898aa0ea2c8ae05f7ab1cdc6f4db
Alice kem_key_hash 0575653c13f068ebc7ffa14fe1135ed9f07b30390d8b03dc2488e6c057668cd6

session            ca10f0f8312a10681a5b3d4ff1c3b4ac02e0de6ed94438d617506370d8e39285
  network 1, name "Vector wallet", k 2, n 2, keys 3, coordinator Alice,
  code a0a1a2a3a4a5a6a7a8a9aaabacadaeaf

policy_hash        74d66bbbe5e0b6be0f006ffe58de8d5316327a04edc90503e18bbc23d1a15cbb
Ready transcript   43c204fa4df3ee102726deeeb3900e2cfdd9c95194fb6da340e0ccec647dd50a
```

The policy is ZIP 48's example "Encoded wallet policy on Testnet", written
in zcash-devtool's `ZPQM` encoding. Its `Z48P` re-encoding is byte for byte
ZIP 48's 223-byte example, and `policy_hash` is the hash that ZIP 48 gives.

The header of a KeyBatch frame from Alice to Bob, with `seq` 1, `created`
1766000100, and the 45-byte payload
`5a50514d01020105416c696365` followed by bytes `00` to `1f`:

```
5a435347 03 01 01
ca10f0f8312a10681a5b3d4ff1c3b4ac02e0de6ed94438d617506370d8e39285
0000000000000000000000000000000000000000000000000000000000000000
15db78e2976f043f03cf4c76f96b8feb5a67b010a3439b9551933c215f5df5f0
9fe50734773e6f3bd7c00bcaceafc93a3ed4898aa0ea2c8ae05f7ab1cdc6f4db
0100000000000000 e405436900000000 0000 0100 2d000000
118a24eed9ec8542b08337feef76896cb23a84294d575bc7ccf3141f21f86991
```

Chunk splits:

| `total` | `count` | Last chunk |
|---------|---------|------------|
| 1 | 1 | 1 |
| 257395 | 1 | 257395 |
| 257396 | 2 | 1 |
| 514791 | 3 | 1 |
| 1048576 | 5 | 18996 |

From `cosign-frame-key.json`, with the first X-Wing draft vector, network 1
and recipient fingerprint `00` to `1f`:

```
kem_key_hash a85c7ea7e8da86fc5cedbb398f2b316d81429fd90c61220dadc1051ef024c1a8
salt         1727414fc3dad5c0fa978f4c5da7acb2069b56c8a97c7764e00250951ff1cae5
key || nonce 184c9f938fb13faf8f08e0a9d99d9ecff4e8c228b4732ac59287936bd8879560
             a68622cd9e060b1e4ab8483d
```


# Open issues

* zcash-devtool, at its main branch, still writes its provisional `ZPQM`
  encoding of key batches and policies, not ZIP 48's `Z48B` and `Z48P`. The
  reference implementation therefore re-encodes each `ZPQM` policy as `Z48P`
  to compute `policy_hash`, and its devtool binding checks the name inside a
  `ZPQM` key batch against the sender's card, because devtool confirms
  cosigners by that name. Both steps go away once devtool writes the ZIP 48
  encodings.


# References

[^BCP14]: [Information on BCP 14: "RFC 2119: Key words for use in RFCs to Indicate Requirement Levels" and "RFC 8174: Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words"](https://www.rfc-editor.org/info/bcp14)

[^protocol-networks]: [Zcash Protocol Specification, Version 2025.6.3 [NU6.1]. Section 3.12: Mainnet and Testnet](protocol/protocol.pdf#networks)

[^zip-0048]: [ZIP 48: Transparent Multisig Wallets](zip-0048.md)

[^zip-0274]: [ZIP 274: Bonsai: A Post-Quantum Transparent Signature Scheme](zip-0274.md)

[^zip-0374]: [ZIP 374: Partially Created Zcash Transaction Format](zip-0374.md)

[^zip-1016]: [ZIP 1016: Community and Coinholder Funding Model](zip-1016.md)

[^RFC10073]: [RFC 10073: Composite ML-DSA for use in X.509 Public Key Infrastructure](https://www.rfc-editor.org/rfc/rfc10073)

[^xwing]: [X-Wing: general-purpose hybrid post-quantum KEM. draft-connolly-cfrg-xwing-kem](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)

[^FIPS203]: [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)

[^FIPS204]: [FIPS 204: Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final)

[^RFC8032]: [RFC 8032: Edwards-Curve Digital Signature Algorithm (EdDSA)](https://www.rfc-editor.org/rfc/rfc8032)

[^RFC7693]: [RFC 7693: The BLAKE2 Cryptographic Hash and Message Authentication Code (MAC)](https://www.rfc-editor.org/rfc/rfc7693)

[^RFC5869]: [RFC 5869: HMAC-based Extract-and-Expand Key Derivation Function (HKDF)](https://www.rfc-editor.org/rfc/rfc5869)

[^RFC8439]: [RFC 8439: ChaCha20 and Poly1305 for IETF Protocols](https://www.rfc-editor.org/rfc/rfc8439)
