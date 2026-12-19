# Adversarial review: milestone 2 (wire version 3, X-Wing encryption)

Scope: `git diff main...m2-pq-encryption` (commits `6375a53`, `7eebaad`, `200ca3e`) and
DESIGN-NOTES.md, "Questions for the human review", item 5. Nothing was fixed. Line numbers
are for `m2-pq-encryption` at `200ca3e`.

**What I checked by running things, not just reading:**

- `cargo test --lib --tests` passes: 16 unit tests, and the 29 in `tests/flow.rs`.
- `tests/vectors/xwing-draft.json` matches byte for byte both
  `dconnolly/draft-connolly-cfrg-xwing-kem@984c2f7:spec/test-vectors.json` (fetched) and the
  copy inside the `x-wing` 0.1.1 crate.
- A small separate program against `x-wing` 0.1.1 showed that `EncapsulationKey` accepts
  a key whose X25519 half is all zeros, and a key whose ML-KEM `t̂` is all zeros (M2).
- `zcash-devtool@8bb1378`'s `Cargo.lock` (fetched) has no `git+` sources at all, and its
  `Cargo.toml` has no `[patch]` section.
- `cargo tree -e features` shows that `chacha20poly1305/zeroize` is turned on only through
  another crate's dependencies (L3).

## Summary

| ID | Severity | Title |
|---|---|---|
| — | Critical | none found |
| — | High | none found |
| M1 | Medium | The cleartext header leaks session, policy, sender, recipient and count to anyone who breaks X25519 later, and it is not needed |
| M2 | Medium | A card KEM key with a degenerate half is accepted, so the SPEC's "neither half alone" property for cards is false, and the test that claims to check it doesn't |
| L1 | Low | The fingerprint and the session ID do not commit to the KEM key, and the v3 key signature has no epoch or expiry, so it can never be revoked |
| L2 | Low | The vector test skips Cosign's own `encapsulate` wrapper, and the HKDF/AEAD layer has no known-answer test |
| L3 | Low | Zeroization: the AEAD key is wiped only because of feature unification, and the HKDF PRK and some X-Wing intermediate values are never wiped |
| L4 | Low | The inner/outer header check compares fields one by one instead of comparing bytes |
| L5 | Low | `derive` accepts a `&[u8]` ciphertext of any length, and the salt hash adds no length prefixes |
| L6 | Low | The `build-deps.sh` librustzcash check is narrow |
| L7 | Low | README "Security status" leaves out the unaudited crates and slightly understates the metadata |
| L8 | Low | `flush` returns on an encryption error without saving which frames were delivered |
| N1 | Nit | The `hazmat` comment is wrong, and `encapsulate_deterministic` is `#[doc(hidden)]`, so not a stable API |

Things I tried that did **not** work, so you don't have to try them again:

- **Re-addressing to another recipient.** The recipient is in the label, in the AAD, and
  in the signed inner header, and the ciphertext decapsulates only under the recipient's
  key. If Bob re-encrypts a frame he received to Carol, step 5 rejects it, and if it
  somehow got past step 5, the session's `h.recipient != self.me` check
  (`src/session.rs:571`) would reject it.
- **Splicing chunks across sessions, recipients or messages.** Every chunk is signed
  separately and carries the session, the recipient, the seq, its index, `count`, `total`
  and `payload_hash`.
- **Replay or reordering.** The encryption layer does not stop either, by design. The
  per-sender `floor`/`seen`/`partial` checks do (`src/session.rs:587-638`), and the outer
  encryption changes none of that. A replayed ciphertext decrypts to the same signed frame,
  which is then rejected as `Replay`.
- **Downgrade to v2 or to plaintext.** `driver::receive` is the only way into the session
  for received frames, and it always goes through `decrypt`. `decrypt` rejects
  `ZCSG…` and every version except 3. There is no negotiation and no algorithm field. v2
  cards and identity files fail with `OldVersion`. A v3 card with its KEM fields removed
  fails with `Format`. A v2 session file cannot load either, because its cards are in
  `card-1` format.
- **Key or nonce reuse.** Every call to `encrypt` does a fresh encapsulation, so every
  frame, chunk, recipient and resend gets its own key. Even if the OS RNG repeated output
  (for example after a VM snapshot is restored), the label differs per (recipient, seq,
  index), so the key differs too. The one exception is a byte-identical resend, which
  then produces a byte-identical ciphertext and leaks nothing. So a fixed nonce for each
  key is safe.

---

## Medium

### M1. The cleartext header is needless classical-only metadata

`src/encryption.rs:44-46`, `169-187`, `286-299`; SPEC.md §5.1; DESIGN-NOTES Q5 (last part).

Every sealed frame begins with 144 bytes in clear: network, session ID, policy ID, sender
fingerprint, recipient fingerprint, seq and chunk index. Only Post's X25519 layer protects
them. The content is post-quantum. This header is not.

**Exploit sketch.** A harvest-now-decrypt-later adversary records Post traffic (at the
server, or at a Tor exit or guard that can tie traffic to a mailbox). Later it breaks
X25519 and, for every frame, learns:

- which wallet it belongs to (the session ID is stable and unique to the wallet),
- who sent it to whom (fingerprints that stay the same across every wallet a person is in),
- the per-pair seq (an exact count of messages, so the setup, proposals and signing
  rounds can be told apart),
- the policy ID.

That is enough to map who cosigns with whom across all their wallets and when they spend.
The README and SPEC §9 state this honestly, so it is a design weakness, not a hidden one.

**Why it is not needed.** The receiver uses the header for two things only:

1. The early `NotForMe` check. But a Contact Mailbox already belongs to one identity, so
   frames arrive at the right identity anyway.
2. The HKDF `info`, which binds fields that the signed inner header binds again and that
   the step 5 equality check enforces.

The only things that must be bound before decryption are things the receiver already
knows: its own fingerprint and its own KEM key.

**Fix (v3 is a breaking version anyway).** Send `"ZCSE" || version || ct || sealed`. Use
`salt = H(ct || pk_recipient)` and `info = label || version || recipient_fingerprint`,
with `aad = magic || version || ct`. After decryption, require
`inner.header.recipient == me`. The session already checks network, session and sender
against its own state. This removes all Cosign metadata from Post's classical layer. Only
Post's own metadata is left (mailbox, size class, timing).

If you keep the header, at least make the README say that it is *Cosign's* header, not
Post's metadata, that stays classical (see L7).

### M2. A card KEM key with a degenerate half passes the card checks

`src/encryption.rs:67-71` (`KemPublicKey::from_bytes`), `src/encryption.rs:461-464` (test),
SPEC.md lines 70-71 and 243-244, README line 22.

`KemPublicKey::from_bytes` checks the length, and runs FIPS 203 §7.2 on the ML-KEM half.
I checked `x-wing` 0.1.1 directly:

- **`pk_X = 0^32` is accepted.** It is a low-order point, so `ss_X` is a constant that
  anyone can compute, and the X25519 half adds nothing.
- **`pk_M` with `t̂ = 0` (`rho` kept) is accepted.** Every coefficient is zero, which is
  less than q, so it passes the modulus check. Then `v = e2 + Decompress(m)`, so anyone can
  read `m` straight off `ct_M`, and `ss_M` is public.

So a card can carry a KEM key that is classical-only or post-quantum-only. Two claims are
then false:

- SPEC §3 says "a key that is only classical or only post-quantum cannot be put there at
  all".
- SPEC §5.1 says a key "with one half replaced, fails its length check or its signature".

The test comment at `encryption.rs:461` says "A key with one half only, **or with one half
emptied**, is no card key". The test only checks truncated slices, not zeroed halves.

**Exploit sketch.** This needs the card owner's signing key, so a stranger cannot do it.
The realistic paths are:

- A buggy or backdoored second implementation, or card generator, or a hardware-signer
  integration, puts `pk_X = 0` (or a `t̂ = 0` ML-KEM key) on a card. Cosign accepts it
  silently. Every frame to that cosigner, including the policy and the PCZTs of the whole
  wallet, is then readable by a quantum adversary (`pk_X = 0`), or by anyone at all
  (`t̂ = 0`) who breaks Post's layer.
- A malicious cosigner gains nothing from this, since it already gets the content.

**Fix.**

- In `KemPublicKey::from_bytes`, reject a `pk_X` that is one of the low-order
  encodings (all-zeros at minimum). Reject an ML-KEM `t̂` that is all zeros.
- Consider `x_wing::DecapsulationKeyRejectNonContrib` on the receiving side as well.
- Fix the test so it really zeroes each half, and fix both SPEC sentences so they say
  what is actually enforced.

---

## Low

### L1. The KEM key is bound only by a signature that never expires

`src/identity.rs:109-111` (`kem_statement`), `src/identity.rs:208-219`
(`fingerprint_of`, still `"ZCosignIdentity1"`), `src/session.rs:170`.

The statement is `fingerprint || kem_key` under `zunker-cosign/v3/kem-key`. It has no
epoch, no expiry, and no binding into the session ID. Today this is safe:

- Only the holder of the composite signing key can sign a KEM key.
- The statement covers the fingerprint, so a KEM key cannot be moved between cards
  (tested).
- Cards come only from files whose fingerprint was compared (`src/main.rs:235`).
- `Identity::generate` signs exactly one key.

It becomes a problem with the rotation that SPEC §3 explicitly plans for:

- **Equivocation.** Cosigners may hold different, equally valid KEM keys for the same
  fingerprint, and nothing in the session forces them to agree.
- **No revocation.** Every v3 card-key signature stays valid forever. Under the v4 plan,
  the card key's secret is deleted once epoch keys exist. If an old card key's secret is
  ever recovered (from a backup, say), an attacker who can feed a victim a card file (the
  victim's own file, at a re-setup, or a "new card" sent by mail) can make frames go to a
  key the attacker reads. The fingerprint check passes, because the fingerprint is the
  same.

**Fix.** Either hash `kem_key` into the session ID now, or put
`H(kem_key)` into the fingerprint, so that every cosigner agrees on it. For v4, make sure
an epoch-less v3 statement is no longer accepted once the identity has published an
epoch key, and give the card key a `not_after` too.

### L2. The vector test skips the wrapper; the KDF/AEAD layer has no known-answer test

`src/encryption.rs:517-539` (test), `src/encryption.rs:79-84`; DESIGN-NOTES "The `hazmat`
feature"; SPEC §3.

What the test covers, and what it doesn't:

- Key generation (`KemSecretKey::from_bytes`) and decapsulation
  (`KemSecretKey::decapsulate`) do run through Cosign's own code.
- Encapsulation calls `pk.key.encapsulate_deterministic` directly (line 533), *not*
  `KemPublicKey::encapsulate`.

So "through the very function that `encrypt` calls" is true only of the library function.
The wrapper (RNG fill, the `[u8;64]` to `Array` conversion, wrapping `ss`) is not
vector-tested. A wrong-randomness bug would be caught only partly, by the
`again != sealed` assertion in `a_frame_decrypts_for_its_recipient_only`.

There is also no fixed vector for the Cosign layer: salt, info, okm split, AEAD with AAD.
Both ends share `derive`, so a change that makes the code disagree with SPEC §5.1 (salt and
info swapped, a different HKDF length, AAD order) would pass every test. A second
implementation could not check itself against this one either.

**Fix.**

- Split the wrapper into `fn encapsulate_from(&self, eseed: &[u8; 64])`. Have
  `encapsulate` fill and call it, and have the vector test call it.
- Add a checked-in known-answer vector:
  `(seed, eseed, signed frame) → sealed bytes`, plus the expected `salt`, `okm` and the
  `sealed` bytes.

### L3. Zeroization gaps

- **AEAD key** (`Cargo.toml:30`). `chacha20poly1305` is declared without the `zeroize`
  feature. `ChaChaPoly1305::drop` wipes the key only with that feature
  (`chacha20poly1305-0.11.0/src/lib.rs:295-306`). It is on today only because another
  crate turns it on through feature unification, and it would silently turn off if that
  crate changes. **Fix:** add `"zeroize"` to the features.
- **HKDF PRK** (`src/encryption.rs:203-205`). The `Hkdf` instance holds the PRK in its
  HMAC state, and `hkdf` 0.13 never wipes it. **Fix:** do extract and expand by hand with
  `hmac` and a `Zeroizing` PRK, or accept the gap and document it.
- **Temporaries** (`src/encryption.rs:82-83`, `109`, `128`):
  - `(*randomness).into()` makes a stack copy of the 64-byte randomness that is never
    wiped.
  - The `SharedKey` that `encapsulate_deterministic`/`decapsulate` return is an `Array`
    with no drop-wipe. Copying it into `Zeroizing` leaves the original behind.
  - `DecapsulationKey::from(*seed)` copies the seed by value.
  - Inside `x-wing`, `rand_m`, `ss_m` and the SHAKE state are not wiped.

  **Fix:** zeroize the returned `SharedKey` in place (`let mut ss = …; let out =
  Zeroizing::new(ss.into()); ss.zeroize();`), and convert by reference where the API
  allows it. Report the in-crate gaps upstream.

Nothing secret reaches logs, errors or `Debug`:

- `KemSecretKey` has no `Debug`. `x_wing::DecapsulationKey`'s `Debug` prints only the
  public key.
- `KemPublicKey`'s `Debug` prints 8 public bytes.
- `EncryptError`/`DecryptError` hold only fixed text and a version byte.
- `driver::receive` logs only `reject.to_string()`.

Decrypted frames are journaled in clear in `inbox/` (`src/store.rs:229-244`) before their
signature is checked. That is the same as before (Post-decrypted frames were journaled
too), but the README's "content is post-quantum" covers data in transit only.

### L4. The equality check should compare bytes, not fields

`src/encryption.rs:315-327`.

The check is complete today and runs before the frame is returned. It covers every field
in the clear header except the version, and the version is checked separately on both
sides. But it is a hand-written list. If a future version adds a field to the clear header
and forgets this list, the field is bound by the KDF but not checked against the signed
header.

**Fix:** `if header_bytes(&inner.header) != *header { return Err(Mismatch) }`. Then any
change to the header automatically changes the check too.

### L5. `derive` takes a ciphertext of any length; the salt hash has no length prefixes

`src/encryption.rs:192-198`, `src/wire.rs:49-60`.

`wire::hash` concatenates its parts with no length prefixes. Today that is unambiguous,
because both callers pass a 1120-byte `ct` and the key is a fixed 1216 bytes. `info` is a
constant 26-byte label followed by a fixed 144-byte header, so it is unambiguous too. But
`ct: &[u8]` lets a future caller pass a different length, and then boundaries can shift.

**Fix:** type it as `&[u8; KEM_CIPHERTEXT_LEN]` (and `seal` too).

### L6. The `build-deps.sh` librustzcash check is narrow

`scripts/build-deps.sh:28`.

The pin itself is sound:

- `checkout` verifies `rev-parse HEAD == $DEVTOOL_REV`, which is a full 40-hex SHA.
- `cargo build --locked` uses the lockfile exactly as it is at that commit.
- The `multisig.rs` constant is cross-checked at line 36.
- I confirmed that the lockfile at `8bb1378` has no git sources at all.

So the grep is defence in depth, and it does not fire today, which is correct. But it
matches only `git+https://github.com/zcash/librustzcash`. These would get past it:

- a fork (`git+https://github.com/<other>/librustzcash`),
- `git+ssh://`,
- a git source for another zcash crate (`orchard`, `sapling-crypto`, `zcash_spec`, …),
- a `[patch]` that points at a `path` (inside the devtool checkout).

The `.pin` SHA-256 is written next to the binary by the same script, so it only shows
that the binary changed after it was built, not where it came from. That was true before
this branch too, and is out of scope here.

**Fix:**

- Refuse any `source = "git+` in `Cargo.lock`, and any `[patch` in `Cargo.toml` /
  `.cargo/config.toml`, unless it is explicitly allow-listed.
- Or compare `Cargo.lock`'s SHA-256 with a value kept in `pins.sh`.

### L7. README "Security status" against what was asked

`README.md:16-36`.

| Required statement | Status |
|---|---|
| Content is post-quantum | ✅ lines 20-24, with "a reader must break both". True only for cards without degenerate keys (M2). |
| Post's outer metadata is still classical | ⚠️ lines 25-28. Mostly right, but what stays classical is **Cosign's own cleartext header**, which only Post's X25519 hides. The list leaves out the **chunk index**, and the size class and timing that Post exposes anyway. "its number" is the per-pair seq, which counts messages exactly; say so. |
| No forward secrecy yet | ✅ lines 29-31 |
| Unaudited crates | ❌ Not in the README. Lines 32-35 say no human has reviewed *the protocol or the code*, but not that `x-wing`, `ml-kem` and `ml-dsa` are unaudited. Only SPEC §3 and DESIGN-NOTES say that. |
| Testnet only | ✅ line 36 |

**Fix:** add "`x-wing` 0.1.1, `ml-kem` 0.3.8 and `ml-dsa` 0.1.3 have not been
independently audited", and change lines 25-28 to: "Cosign's cleartext header (wallet,
policy, sender, recipient, message number, chunk index) is hidden only by Post's classical
X25519 layer." Or drop the header (M1).

### L8. `flush` returns without saving on an encryption error

`src/driver.rs:90`.

`encrypt(...)?` returns early. Frames earlier in the loop were marked `delivered` in
memory but not saved, so the next run sends them again. That is harmless: the receiver
rejects them as `Replay`, so this is only noise, and it only happens when the RNG fails
or there is an outbox/roster mismatch (`NotAFrame`/`WrongCard`). **Fix:** call
`self.save()?` before propagating the error, as the send-failure branch does.

---

## Nit

### N1. The `hazmat` comment

`Cargo.toml:25-27`.

In `x-wing` 0.1.1, `encapsulate_deterministic` is `pub` and `#[doc(hidden)]` whether or
not `hazmat` is on. The feature changes only the docs. So the comment "`hazmat` gives
`encapsulate_deterministic`" is wrong. More importantly, a `doc(hidden)` function is not
part of the crate's semver promise. The `=0.1.1` pin covers this for now. Re-check it on
every bump.

---

## Answers to DESIGN-NOTES.md, "Questions for the human review", item 5

**a. The label and the salt: is anything missing that a re-addressed or replayed
ciphertext could exploit?**

No.

- The `info` binds magic, version, network, session, policy, sender, recipient, seq and
  index. The salt binds the full `ct` (both halves) and the recipient's full KEM key (both
  halves). Every input is fixed-length, so there are no collisions from concatenation
  (L5 is about keeping it that way).
- Re-addressing fails three times over: wrong decapsulation key, a different label, and
  the inner signed recipient.
- The encryption layer does not prevent replay, and doesn't need to: replay is handled
  by the session's seq rules, which see the same signed frame.
- `kind`, `created`, `count`, `total` and `payload_hash` are not in the label, but they
  are signed, which is enough.
- Since the inner check enforces every label field anyway, the label is
  belt-and-braces. That redundancy is what makes the cleartext header removable (M1).

**b. The check that the signed header inside equals the cleartext header.**

Complete for every field the clear header carries, and done before `decrypt` returns, so
before any use of the payload. The version is checked separately on both sides. The
signature itself is verified later, in the session (§5 step 3), which is correct for
sign-then-encrypt with the recipient inside the signature. Recommendation: compare
re-serialized bytes rather than a list of fields (L4).

**c. `encapsulate_deterministic` with OS randomness.**

Correct use:

- 64 fresh bytes from `getrandom::fill`. The crate splits them as the draft says (32 for
  ML-KEM `m`, 32 for the X25519 ephemeral scalar).
- A new draw for every call.
- An RNG failure becomes `OsRandomFailed`, which reaches the caller of `flush` as an
  error. It never produces a weak key. Key generation is the same.

The draft -11 vectors are genuine (they match upstream byte for byte), and they pass for
keygen, encapsulation and decapsulation. Encapsulation goes through the library function
but not through Cosign's wrapper (L2). The stack copy of the randomness is not wiped
(L3). The function is semver-unstable (N1).

**d. Leaving the cleartext header to Post's classical encryption.**

Acceptable for a testnet milestone, and documented honestly. But it isn't necessary, and
it is the largest post-quantum gap left in the channel: it gives a future quantum
adversary the whole social and activity graph of every wallet. The header can be dropped
without losing any binding (M1). I recommend doing that in v3, while the wire format is
breaking anyway, rather than waiting for Post's PQ handshake or pairwise mailboxes.

**Also checked, outside item 5 (brief item 5, card keys).**

- The KEM-key signature covers `fingerprint || kem_key`, and the fingerprint covers the
  name, the signing key and the mailbox. So it is the right fingerprint, and the binding
  is unambiguous: one byte of name length, a fixed-length key, and the mailbox last.
- Swapping the KEM key, swapping the signature, signing over another fingerprint, and
  signing under another context are all rejected (tested in
  `a_kem_key_that_is_not_signed_is_rejected`).
- The composite signature means a quantum forger of Ed25519 alone cannot substitute a
  key.
- Mixing old and new cards fails closed with `OldVersion`, and the v2 rejection paths do
  not open a downgrade.
- What is left is in L1 (no commitment in the session, no expiry) and M2 (degenerate keys
  accepted).
