# Security review of Zunker Cosign, milestone 1

Reviewed at `eafac1e`. Scope: README, SPEC.md, DESIGN-NOTES.md and all of `src/`, plus the parts
of devtool (PR #283 at `23870ea`), `ml-dsa` 0.1.3, `ed25519-dalek` 3.0.0 and Post that Cosign
relies on. This is an adversarial code review, **not** the independent cryptographic review the
README asks for. The fixes are listed at the end, in "Status of the fixes".

**Verdict.** No finding lets an outsider, the Mailbox Server or a single cosigner spend, forge a
message or change the policy. One High finding lets a single cosigner leave the honest cosigners
in different states, which can lock funds. It was reproduced with a throwaway test against
`tests/flow.rs`. Everything else is denial of service, privacy or hygiene.

| ID | Severity | Title |
|---|---|---|
| H1 | High | One cosigner can make some honest cosigners active and others refused for good |
| M1 | Medium | devtool talks to lightwalletd directly, not over Tor |
| M2 | Medium | Anyone who knows a mailbox address can fill the held-frame inbox for good |
| M3 | Medium | One cosigner can grow another's state to gigabytes |
| M4 | Medium | Confidentiality is classical and has no forward secrecy (documented) |
| L1 | Low | Files named by 4-byte IDs can collide, and the IDs can be ground |
| L2 | Low | The name inside a key batch is not checked against the sender's card |
| L3 | Low | devtool's error text, with local paths, goes to the other cosigners |
| L4 | Low | A Status is not checked against the policy; its txid is shown unchecked |
| L5 | Low | The refusal message blames the coordinator for any cosigner's equivocation |
| L6 | Low | Secret key bytes are copied to the stack without being zeroized |
| L7 | Low | The devtool binary and its text output are trusted without checks |
| L8 | Low | Identity files are not encrypted at rest (DESIGN-NOTES question 4) |
| L9 | Low | The outbox is never trimmed |
| I1–I4 | Info | Withheld last messages, server metadata, crate version ranges, state-file tampering |

## High

### H1. One cosigner can make some honest cosigners active and others refused for good

`src/session.rs:714-728` (`compare_acks`), `src/session.rs:596-602` (`conflict`),
`src/session.rs:737-779` (the gate), `src/main.rs:291-310` (`address`).

The gate makes each cosigner wait until **it** holds n matching acknowledgements. Nothing makes
the honest cosigners agree with **each other** that the setup succeeded. A PolicyAck names no
recipient, but it travels in per-recipient frames, so a cosigner can show different
acknowledgements to different people.

**Exploit sketch** (2-of-3, Carol malicious, reproduced):

1. The setup runs honestly up to the acknowledgements.
2. Carol sends Alice a correct PolicyAck. To Bob she sends, under the same sequence number, a
   PolicyAck that she signed over one altered batch digest.
3. Bob acked before he saw Carol's, so Alice gets three correct acknowledgements, records the
   policy and becomes **Active**. `address` works for her: it checks `usable_policy()` and nothing
   else.
4. Bob refuses for good (`compare_acks`). His Status "refused" reaches Alice, but `address`,
   `propose` and `sign` ignore peer refusals.
5. Alice gives out the address and coins arrive. Bob's Cosign refuses this wallet forever, so
   only Alice and Carol can spend: **Carol can hold the funds to ransom.**

The variant with a second, conflicting PolicyAck sent after the first works the same way against
any cosigner that has not recorded yet. The fix for the earlier flaw only protects cosigners that
already recorded.

Throwaway test result: `Alice Active, Bob Refused, Alice sees refusals [("Bob", "Carol
acknowledged a different policy: ...")]`, and `usable_policy_file()` succeeds for Alice.

**Suggested fix.** Add a second round before any address exists:

- After recording, each cosigner signs a *Ready* statement over `session || policy_hash ||
  ack_digest`, where `ack_digest` hashes the n acknowledgements it holds. Send it to all.
- `address` (and so any deposit) requires a valid Ready statement from **all n** cosigners over
  the same `ack_digest`. Any peer refusal blocks it.
- Once a cosigner has seen n Ready statements, it never refuses that wallet.

Bob never sends Ready, so Alice never shows an address. Carol can still stop the setup, but only
before any funds exist. This is the strongest guarantee possible without a broadcast channel. Add
the reproduction above as a regression test.

## Medium

### M1. devtool talks to lightwalletd directly, not over Tor

`src/multisig.rs:112-125` (`propose`), `src/multisig.rs:144-157` (`finalize --broadcast`);
`README.md:46-47`.

Cosign passes `-s server` but not `--connection tor`, and devtool's default is `direct`
(`remote.rs:262-271` in devtool). `propose` looks up the threshold address's coins
(GetAddressUtxos), and `finalize` submits the transaction.

**Exploit sketch.** The lightwalletd operator, or anyone watching that TCP connection's
endpoints, links the proposer's IP address to the wallet's address. It links the finalizer's IP
address to the transaction. The README's "They do not see your IP address" is true only of the
Mailbox Server, and readers will take it more broadly.

**Suggested fix.** Pass `--connection tor` by default, with an explicit `--direct` for regtest
(the server is on localhost there). Word the README claim precisely.

### M2. Anyone who knows a mailbox address can fill the held-frame inbox for good

`src/driver.rs:95-98`, `src/store.rs:168-177`.

A frame that parses but names an unknown session is kept, unauthenticated, because no roster is
known to check it against. `trim_inbox` keeps the **oldest** 512 frames and deletes the newest.
Held frames never expire.

**Exploit sketch.** A stranger with someone's card (the mailbox address is on it) deposits 512
well-formed frames with random session IDs. They stay forever. From then on, every frame for a
wallet that this home has not joined yet, or that is not the one open, is deleted on arrival. The
Post cursor has already moved, so the sender believes it was delivered. Gaps show only if a later
message arrives.

**Suggested fix.** Expire held frames, after 30 days like the Post Envelope, and evict the oldest
rather than the newest. Hold frames per session ID with a small cap per session. Better still,
hold only frames whose `sender` fingerprint appears on a card this user has imported, then verify
the signature before keeping them.

### M3. One cosigner can grow another's state to gigabytes

`src/session.rs:49-52` and `540-570`; `src/store.rs:121-125`.

Per sender, the session keeps up to 256 proposals and 256 signed copies of up to 4 MiB each, plus
8 partial messages of up to 4 MiB. That is about 2 GiB per cosigner, stored as hex in
`session.json` and rewritten on every save.

**Exploit sketch.** A malicious cosigner sends 256 large, valid-looking proposals. Each honest
victim's `session.json` grows past what fits comfortably in memory, every command slows or fails,
and the k honest cosigners can no longer spend through Cosign. That contradicts the design rule
that "one cosigner must not be able to block the funds of the others".

**Suggested fix.**
- Cap a PCZT at what a relayable transaction needs (about 400 KB).
- Cap the bytes, not only the count, of proposals and copies per sender. Keep at most a few open
  proposals per sender.
- Store payloads in separate files that are not rewritten on every save.
- Let a user drop a cosigner's proposals.

### M4. Confidentiality is classical and has no forward secrecy (documented)

SPEC.md §9; DESIGN-NOTES "Zunker Post" 1.

Post's first Envelope uses Orchard-style key agreement: a fresh `esk` for each Envelope, a key
`K` that is unique to each `epk`, and receivers that reject a repeated `ephemeralKey`. So there is
no nonce or key reuse. But a quantum adversary who records the traffic today can later read every
PCZT: addresses, amounts and policy. Anyone who obtains the mailbox key can read every message
still stored. This is documented and belongs in Post, but it limits the PQ claim: **signatures
are post-quantum, secrecy is not.** Say this in the README's first threat-model bullet, not only
in SPEC §9.

## Low

### L1. Files named by 4-byte IDs can collide, and the IDs can be ground

`src/driver.rs:176` (`received-{short}.batch`), `src/driver.rs:338` and `348`; `src/wire.rs:86`
already warns "Never compare these".

The name is inside the fingerprint, so a cosigner can find a name whose fingerprint shares its
first 4 bytes with another cosigner's in about 2³² BLAKE2b evaluations, which takes minutes.
`build_policy` then writes both batches to one file, and passes devtool the same path twice.

**Impact.** devtool refuses duplicate names and keys (`messages.rs:708-716`), so the result is a
refused setup. That is denial of service, which any cosigner can cause anyway. But the policy is
then not a function of the batches, and a later devtool that accepted duplicates would turn this
into a policy with one cosigner's keys twice.

**Fix.** Name files by roster index or by the full ID.

### L2. The name inside a key batch is not checked against the sender's card

`src/session.rs:577-581` (`is_batch` checks only the magic, version and network);
`src/driver.rs:249-255`.

devtool's `--confirmed` matches cosigners **by the name inside the batch**. A cosigner whose batch
carries another name makes `accept` fail on every round, with an error and not a refusal, so the
wallet stays in "Recording" forever.

**Fix.** Parse the batch header, or use devtool `check` output, and require name = card name and
batch type = 2. Refuse otherwise.

### L3. devtool's error text, with local paths, goes to the other cosigners

`src/driver.rs:198-199` and `219-221` put devtool's stderr into the refusal reason.
`src/driver.rs:267-272` sends it as Status text: 200 printable characters, which typically
include `/Users/<name>/…`.

**Fix.** Send a fixed reason code and keep the details local.

### L4. A Status is not checked against the policy; its txid is shown unchecked

`src/session.rs:496` and `563-570`: a Status with **any** non-zero policy is accepted after the
policy exists. `reported_txid` shows "X reports it submitted as …" with an unchecked txid and a
proposal ID that may name no proposal.

**Fix.** Apply `same_policy` to Status when it carries a policy. Ignore a Broadcast for an unknown
proposal, and say in the output that the txid is the sender's claim.

### L5. The refusal message blames the coordinator for any cosigner's equivocation

`src/session.rs:724-726`: "the coordinator did not send every cosigner the same one". In H1, the
cheater is Carol, not the coordinator.

**Fix.** Name the cosigner whose acknowledgement differs and say what differed: the policy hash,
or the digest of which batch.

### L6. Secret key bytes are copied to the stack without being zeroized

`src/composite.rs:48-51` (`(*seed).into()`), `src/composite.rs:60-62`, and
`src/identity.rs:249-250` (`*self.signing.to_bytes()`, `*self.mailbox`).

Dereferencing a `Zeroizing<[u8; N]>` by value copies it into a temporary that is not wiped. The
long-lived keys themselves are wiped on drop, which I checked for both `ml_dsa::SigningKey` and
`ExpandedSigningKey` (`signing.rs:225-234` and `660-667`) and for `ed25519_dalek::SigningKey`. No
`Debug` exposes a secret: `Identity`, `SigningKey` and `IdentityFile` have none, and the default
log level is `error`.

**Fix.** Work through references (`seed.as_ref().try_into()`, `hex::encode(&self.mailbox[..])`).

### L7. The devtool binary and its text output are trusted without checks

`src/multisig.rs:160-166` parses text meant for people. The binary's path is stored in
`session.json` (`src/multisig.rs:21-30`) and run as is, and its commit is pinned only at build
time.

**Fix.**
- Record the binary's hash at `init`/`join` and check it before each run, or check
  `--version` for the pinned commit.
- Move to `--json` when devtool has it (DESIGN-NOTES devtool 1).

### L8. Identity files are not encrypted at rest

See the answer to question 4 below.

### L9. The outbox is never trimmed

`src/session.rs:331-332`. Every frame ever sent stays in `session.json` for `--resend`. Over a
wallet's life this grows without bound.

**Fix.** Drop delivered frames for completed proposals after a period. Keep the setup messages.

## Informational

- **I1.** A server can withhold a cosigner's **last** message without trace. `missing()` sees only
  gaps below a later number. This is inherent to the design; a periodic Status carrying the
  sender's highest sequence number would expose it.
- **I2.** **What Post and Tor see.** Servers are onion services (`deploy/testnet-servers.json`), so
  there are no Tor exits on this path. A server sees deposit and fetch times, size classes and
  counts per Contact Mailbox. Bursts of deposits into the same few mailboxes during a setup or
  spend let it guess which mailboxes form one wallet. It can drop, delay, reorder or replay
  Envelopes. Replays are rejected by Post (`ephemeralKey`) and by Cosign (`seq`), and the rest
  becomes gaps or delays. It cannot read, alter or forge anything.
- **I3.** Cargo.toml uses caret ranges (`ml-dsa = "0.1.3"` allows 0.1.x). `Cargo.lock` and
  `--locked` in CI pin the versions. Consider `=0.1.3` for the two signature crates, so that a new
  version is a deliberate change.
- **I4.** The `BadAck` check that re-verifies acknowledgements read from `session.json` does not
  stop a local attacker who can write that file, because the roster's cards are in the same file.
  Say that it guards against bugs, not tampering.

## Checks that passed

| Area | Result |
|---|---|
| Domain separation | Distinct BLAKE2b personalizations (`ZCosignIdentity1`, `ZCosignSession_1`, `ZCosignPayload_1`, `ZCosignKeyBatch1`, `ZCosignProposal1`, devtool's `ZcashPQMultisigP`). Two signature contexts, `zunker-cosign/v1/frame` and `…/policy-ack`, under the RFC 10073 prefix and label. The identity key signs nothing else. All length-prefixed or fixed-length, so encodings are unambiguous. |
| Binding | Each frame signs network, session, policy, sender, recipient, seq, index, count, total and payload hash, plus the chunk (`frame.rs:185-216`). A frame forwarded to another cosigner is `NotForMe`. Another wallet or a new setup has another session ID. Replays and reused numbers are rejected by `(sender, seq)` (`session.rs:439-467`), and all chunks of one message must agree on every signed field. Order is free by design. Policy binding for proposals and copies: `session.rs:586-591` and `681-690`. |
| Composite signature | Both components must verify (`composite.rs:137-138`). Fixed lengths, one algorithm, no negotiation, so nothing can be stripped or downgraded. Ed25519 uses `verify_strict` and rejects weak keys. The ML-DSA context is the RFC label. The RFC 10073 vectors pass. Signature malleability does not matter, since replay detection uses seq and payload hash, not signature bytes. |
| Impersonation | Post does not authenticate senders, so a cosigner can deposit anything into another's mailbox. Every frame needs the claimed sender's composite signature and names its recipient, so a cosigner cannot speak as another or re-target another's frames, which it cannot even decrypt. |
| Chunking | Exactly one encoding: the frame size is at most 262100 bytes, `count = ceil(total / CHUNK_LEN)`, and chunk lengths are exact (`frame.rs:101-139`). The signature is checked before anything is buffered, and the payload is hashed once all chunks are present. Memory per sender is bounded (see M3 for how large the bound is). |
| PolicyAck | **A coordinator cannot get the cosigners to accept different policies.** Each cosigner rebuilds the policy from batches that their owners signed to it, compares the bytes, and accepts only n acknowledgements over the same policy hash and the same batch digests. A cosigner that sends different batches to different people is caught by the digests. What a cosigner *can* do is H1: split who considers the setup finished. |
| Mainnet | Refused everywhere I found. `Network` has no Mainnet variant (`frame.rs:28-56`). A key batch must carry network byte 1 or 2 (`session.rs:577-581`), and devtool writes 0 for Mainnet (`messages.rs:317`), so a Mainnet devtool wallet cannot even issue a batch. The policy is rebuilt from those batches. `--post-loopback` is refused off regtest (`channel.rs:65-67`). devtool rejects `t1` addresses on a test wallet, and a Testnet transaction cannot be mined on Mainnet. Remaining reliance: devtool's network byte. |

## Answers to the DESIGN-NOTES questions

1. **RFC 10073, and `ml-dsa` without an audit.** The construction matches the RFC:
   - `M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)`, with the label as the ML-DSA
     context, strict Ed25519, and both components required.
   - The working group's vectors pass, and an own signature reproduces the Ed25519 half exactly.

   An unaudited `ml-dsa` is acceptable for testnet. Its failures are bounded by the composite: a
   verification bug that accepted forgeries would still face Ed25519, which is classically secure
   today, and a signing side channel would leak only the ML-DSA half. Before mainnet:
   - pin it exactly (I3);
   - add the NIST ACVP / Wycheproof ML-DSA-65 vectors, both sigGen and sigVer including invalid
     cases;
   - and either get an audit or cross-check verification against a second implementation, such as
     `libcrux-ml-dsa`, in tests.
2. **Is everything the cosigners must agree on in the session hash?** Yes, for security: network,
   wallet name, k, n, keys per cosigner, every identity (name, key and mailbox, via the
   fingerprint), the coordinator, and the code. The protocol version is in the personalization.
   Anything else that ends up in the policy, such as devtool's encoding version, is caught by the
   byte-for-byte comparison of the rebuilt policy. The Post server list need not be in it. One
   addition worth considering: hash `PAYLOAD_TYPE` and the devtool commit into the session, so
   that two incompatible builds fail at once with "another session" and not later with a refusal.
3. **Refusing for good on any conflict.** Ending a setup that has not finished is the right
   choice, because continuing with a cosigner that contradicts itself is worse. But as built, "for
   good" applies per cosigner, and that is H1. The rule is safe only together with the Ready round
   proposed there: no cosigner shows an address until all n have said Ready, and none refuses
   after it has seen n Ready statements.
4. **Identity files at rest.** Encrypt them for mainnet. The signing key lets a thief impersonate
   the user on the channel: propose, send copies, refuse setups (H1) and send equivocating
   acknowledgements. The mailbox key lets it read every PCZT. Neither can spend.
   - Use devtool's age identity, the one that already protects the seed, so that the user has one
     secret, not two.
   - Unattended polling needs only the mailbox key. Consider keeping that one decrypted and
     encrypting only the signing key, which is needed only to send.

## Suggested order of fixes

1. H1, with its regression test.
2. M1 and M3.
3. M2.
4. L1–L5 together, since they are small.
5. The rest before mainnet.

## Status of the fixes

Fixed on branch `review-fixes`. The wire protocol is now version 2 (SPEC.md).

| ID | Fix | Tests |
|---|---|---|
| H1 | A Ready round over all n acknowledgements, and signed refusals with evidence that name the cheater. Addresses need n identical Ready statements; a cosigner never refuses after its own Ready, so it keeps signing | `split_acknowledgements_never_show_an_address_and_name_the_cheater`, `equivocation_in_the_ready_round_is_caught_and_the_coins_stay_spendable`, `an_accusation_needs_real_evidence`, `honest_wallets_of_2_of_3_and_3_of_5_complete` |
| M1 | devtool runs with `--connection tor`, and fails closed; `--no-tor` must be chosen at setup | e2e (regtest server on localhost) |
| M2 | Held frames only from known or `expect`ed cosigners, signature checked, 64 per sender and 256 per session, oldest kept | `strangers_cannot_crowd_out_held_messages_of_expected_cosigners` |
| M3 | Per-sender caps on proposals, copies, statuses, incomplete messages and bytes; a total cap; a cap on `session.json` | `a_cosigner_cannot_grow_the_state_past_its_limits` |
| M4 | Wire version 3 (milestone 2): every frame is encrypted to its recipient with X-Wing (X25519 + ML-KEM-768), under a KEM key that the card carries and the identity signs (SPEC.md section 5.1). Forward secrecy is still open (DESIGN-NOTES.md, "Forward secrecy") | `x_wing_draft_vectors`, `nist_acvp_ml_kem_768_vectors`, `tampering_with_either_half_of_the_ciphertext_fails`, `a_classical_only_or_post_quantum_only_downgrade_is_impossible`, `a_ciphertext_cannot_be_redirected_to_another_recipient`, `a_ciphertext_for_one_cosigner_cannot_be_redirected_to_another`, `a_kem_key_that_is_not_signed_is_rejected`, `frames_travel_encrypted_to_their_recipient_only` |
| L1 | File names use 16-byte IDs | |
| L2 | The name in a key batch must be the sender's card name | `a_key_batch_under_another_name_is_refused_and_names_its_sender` |
| L3 | No local paths in errors; refusals carry a reason code, not text | `devtool_errors_show_file_names_not_paths` |
| L4 | Status: only code 3, for this policy and a known proposal; the txid is shown as a claim | `a_status_must_name_a_proposal_of_this_policy` |
| L5 | Refusals name the cosigner proven to have equivocated | `a_replaced_key_batch_is_refused_by_everyone` |
| L6 | Secret copies are zeroized | |
| L7 | devtool commit pinned, and the binary's SHA-256 checked before every run | `only_the_pinned_devtool_binary_runs` |
| L8 | Not fixed: listed in DESIGN-NOTES.md, "Before Mainnet" | |
| L9 | Delivered frames leave the outbox once the recipient confirmed them | `the_outbox_keeps_only_frames_not_yet_confirmed` |
| I3 | `ml-dsa` and `ed25519-dalek` pinned exactly | `nist_acvp_ml_dsa_65_vectors` (NIST ACVP keyGen and sigVer) |
