# Testing

## Results, 2026-12-19 (milestone 2, wire version 3, after REVIEW-M2.md)

macOS 26 (arm64, 8 cores, 8 GB), Rust 1.100.1, the components of
[scripts/pins.sh](scripts/pins.sh): devtool main at `8bb1378` (the merge of PR #283, on the
released librustzcash crates), Post at `d590796`, Zebra v8.0.0 at `55fd7f7`, lightwalletd
at `8e77e25`.

| | Result |
|---|---|
| Unit tests | 25 of 25 pass, among them the RFC 10073 vectors, NIST ACVP ML-DSA-65 and ML-KEM-768, the X-Wing draft vectors through Cosign's own encapsulation, and the known answer of the frame-key layer |
| Protocol tests (`tests/flow.rs`) | 30 of 30 pass, all over encrypted frames |
| Regtest end to end (`tests/e2e_regtest.py`) | 12 of 12 checks pass; the setup of three concurrent processes took 52 s; spent as `f77499a1...` |
| Public Testnet: setup | **Done**: fresh devtool wallets, identities and homes; 2-of-3 with the Ready round, over Tor and the public Post server, in 5 min 48 s |
| Public Testnet: fund and spend | **Done**: funded by `bdd24b4a...` (height 4,762,188), 2 of 3 signed, spent by `719af97f...` (height 4,762,194) |
| Clippy with `-D warnings`, rustfmt, rustdoc, cargo-deny | Clean |
| Human review of the cryptography | **Not done**; REVIEW-M2.md is an internal review |

### The tests of milestone 2

| Property | Tests |
|---|---|
| The KEM and its parts match their standards | `x_wing_draft_vectors` (the draft's 3 vectors, through `KemPublicKey::encapsulate` itself, with a test-only randomness hook), `nist_acvp_ml_kem_768_vectors` (keyGen, encapsulation, decapsulation with implicit rejection, both key checks), `the_hidden_encapsulation_is_unchanged` (x-wing's `#[doc(hidden)]` function, recomputed from its parts) |
| The layer above X-Wing matches SPEC.md 5.1 | `the_frame_key_layer_matches_its_known_answer` (salt, HKDF, ChaCha20-Poly1305 and AAD, against `tests/vectors/cosign-frame-key.json` from the separate Python implementation `cosign-frame-key.py`), `hkdf_by_hand_matches_rfc_5869` |
| No Cosign metadata in clear (REVIEW-M2.md M1) | `no_cosign_metadata_travels_in_clear`, `the_inner_check_compares_canonical_bytes`, `derive_rejects_inputs_of_the_wrong_length` |
| Degenerate KEM keys are refused (REVIEW-M2.md M2) | `degenerate_kem_keys_are_rejected` (X25519 all zero and the 13 other small-order encodings, ML-KEM `t̂` all zero, coefficients q and 4095 in both positions), `a_card_with_a_degenerate_kem_key_is_refused` |
| The KEM key's hash, epoch and expiry are signed | `the_kem_epoch_and_expiry_are_signed`, and `flush_saves_what_it_delivered_before_an_encryption_error` (no frame goes to an expired key; what was delivered before is saved) |
| Tampering with either half of a ciphertext fails | `tampering_with_either_half_of_the_ciphertext_fails` (every byte of the prefix and of `ct_M` and `ct_X`, and a sample of the rest; halves swapped from another encapsulation) |
| No classical-only or post-quantum-only downgrade | `a_classical_only_or_post_quantum_only_downgrade_is_impossible`, `the_shared_secret_needs_both_halves` |
| A ciphertext cannot be redirected to another recipient | `a_ciphertext_cannot_be_redirected_to_another_recipient`, `a_ciphertext_for_one_cosigner_cannot_be_redirected_to_another`, `a_frame_decrypts_for_its_recipient_only` |
| A KEM key that is not signed is rejected | `a_kem_key_that_is_not_signed_is_rejected`, `a_session_with_an_unsigned_kem_key_does_not_load` |
| Wire version 2 is rejected, with an error that says so | `messages_of_wire_version_2_are_rejected_with_a_clear_error`, `cards_and_identities_of_wire_version_2_are_refused_clearly` |
| Nothing travels in clear | `frames_travel_encrypted_to_their_recipient_only` |
| The protocol is unchanged under encryption | the 25 earlier tests of `tests/flow.rs`, and the regtest run |

Not tested: more than 3 cosigners, three separate machines (the processes were separate,
the machine was one), Linux, and fuzzing of the frame parser.

## Running them

```sh
cargo test                                   # no network, no other components

scripts/build-deps.sh --regtest              # long: builds Zebra; needs Go and protoc
cargo build --bins --examples
python3 tests/e2e_regtest.py                 # Python 3.11 or later
```

## The regtest run

Zebra, lightwalletd and a Post Mailbox Server run on loopback. Alice, Bob and Carol have
separate devtool wallets and Cosign homes, and every command is its own process. The script
carries only cards, fingerprints and the join code between them. Post is reached without Tor
here (`--post-loopback`, which Cosign allows for regtest wallets only). The frames are
encrypted as on Testnet.

```
ok   a card that does not match the fingerprint is refused
ok   a policy with a tampered key batch is refused by its owner and by the third cosigner
ok   policies that differ between cosigners are refused by both
ok   a key batch changed in transit is rejected: in the ciphertext, and in the content
ok   three concurrent processes set up a 2-of-3 wallet in 52 s
ok   all three show the same address
ok   two payments of 60000000 zatoshis to the wallet are mined
ok   sign shows the payment and the fee, and signs only after a yes
ok   a signature from a non-member is rejected, also under a member's name
ok   replayed messages are rejected
ok   one signature does not make a transaction
ok   two of three cosigners spent two coins; fee 40000 zatoshis; mined as f77499a1154c34e5ff14b38df4a8d472f22ac87ab2b1765a97fbcb26dbf587b3
```

The spend was proposed by Bob, signed by Alice and Carol, and finalized by Bob, who had not
signed. The fee is the 40,000 zatoshis that devtool's own test expects.

## The required negative tests

The dishonest side is `examples/adversary.rs`, which sends what an honest Cosign never
sends. The honest side is the real command.

| Attack | Regtest | `tests/flow.rs` |
|---|---|---|
| Tampered key batch | The coordinator puts Mallory's keys in Bob's place: Bob *and* Carol refuse. One byte of Bob's batch changed on the way: rejected, and the real one still works | `a_replaced_key_batch_is_refused_by_everyone`, `a_changed_key_batch_is_rejected_and_the_real_one_still_works`, `a_changed_byte_anywhere_is_rejected` |
| Policy that differs between cosigners | The coordinator sends Bob and Carol different batches of its own, each with the policy that fits. Each policy is right by itself; the acknowledgements expose it | `a_policy_that_differs_between_cosigners_is_refused`, `a_lower_threshold_is_refused` |
| Replayed message | Alice's signed copy and Bob's proposal, sent again to Carol | `replays_are_rejected`: to the same cosigner, to another one, into another wallet, and with a used number |
| Signature from a non-member | Mallory, who has a cosigner's session file, sends a signed copy under Mallory's own name and under Bob's | `non_members_are_rejected` |
| Split acknowledgements (REVIEW.md H1) | Carol sends Alice and Bob different acknowledgements. Nobody shows an address; Alice and Bob both name Carol | `split_acknowledgements_never_show_an_address_and_name_the_cheater` |
| Equivocation in the Ready round | Carol's Ready to Bob carries a second acknowledgement of hers. Both name her; no address; the coins can still be spent | `equivocation_in_the_ready_round_is_caught_and_the_coins_stay_spendable` |
| False accusation | Bob forges "evidence" against Carol | `an_accusation_needs_real_evidence` |
| Flooding (REVIEW.md M2, M3) | A cosigner floods proposals and incomplete messages; a stranger floods the held inbox | `a_cosigner_cannot_grow_the_state_past_its_limits`, `strangers_cannot_crowd_out_held_messages_of_expected_cosigners` |

After each refused setup, the regtest test also checks that `address`, `propose`, `sign` and
`finalize` all fail. `no_policy_is_usable_before_every_acknowledgement` checks the same for
a setup in which one cosigner stays silent.

**Found by review and fixed:** in a finished wallet, a second, different acknowledgement
from one cosigner made the others refuse the wallet for good, so one dishonest cosigner could
have blocked a 2-of-3. It now ends a setup only. Covered by
`an_acknowledgement_counts_only_for_its_signer_and_content`.

## Public Testnet

`testnet.zec.rocks:443` is on NU8. `zcash-testnet.chainsafe.dev:443` answered HTTP 464 to
gRPC.

```sh
scripts/testnet.sh homes/testnet-v3z <post>/deploy/testnet-servers.json
```

**Wire version 3 after ZIP-NOTES.md, 2026-12-19.** ZIP 48 policy hash and network bytes,
key-only fingerprint, signed card statement with an opaque transport address, session
without the payload type or the devtool commit. Fresh devtool wallets, identities and
homes; no `--no-tor`. Three processes set up a 2-of-3 wallet through the Mumbai Post
server, each with its own Tor client, in 5 min 48 s, wallet and identity creation included.
None caught, refused or rejected anything. All have the policy ID (ZIP 48's policy hash)
`f0ee49fa98440e88503d094622bbbca3bcfe7b164a8cb2a5d0dbbb1815ddc279` and the address

```
tutest1lrulz4ggdtg6rjpx0p6r58vcakz0rdgadeewdcqvue7azcp05l7raj94r2tu0p0rc6aux9lcgcz96axdaqgu8wrh
```

| Step | Who | Result |
|---|---|---|
| Shield 0.0188 TAZ | The previous run's Alice devtool wallet, over Tor | `d6a96f14ed7cd825b9911787b2a82d41315a61c9c061197ccbeb76467622c6b1` |
| Pay 0.019 TAZ to the address | The same wallet, over Tor (the first try failed: a Tor exit could not resolve the server) | `bdd24b4a35c7dbe13768bc302205d0be46e46f1292f2b38d509c621000488fdf`, height 4,762,188 |
| `propose` | Bob | Proposal `c7ff5b89...`: 0.0188 TAZ to `tmCzcfua...`, fee 20,000 zatoshis |
| `sign` | Alice | Signed copy to all |
| `finalize` | Carol | Refused: "the proposal has 1 of 2 signatures" |
| `sign` | Carol | Signed copy to all |
| `finalize` | Bob | `719af97fe66ce081996e816707bbb401e25ddd7d22547e36bb0a208c711262d0`, height 4,762,194 |

Both transactions are version 7 (9,247 and 15,895 bytes); the cipherscan API reports both
as `confirmed` and `isCanonical: true`. From `propose` to `finalize` it took 4 min 47 s;
`sign` ran with `--yes`, because a script drove it. The attacks were not repeated on
Testnet. Regtest end to end passed in full the same day (`tests/e2e_regtest.py`).

**Wire version 3 after REVIEW-M2.md, 2026-12-19.** No Cosign header in clear any more
(M1), degenerate KEM keys refused (M2), KEM-key hash, epoch and expiry signed (L1). Fresh
devtool wallets, identities and homes; no `--no-tor`. Three processes set up a 2-of-3 wallet
through the Mumbai Post server, each with its own Tor client, in 6 min 20 s, wallet and
identity creation included. Each holds Ready statements from all three over the same
acknowledgements; none caught, refused or rejected anything. All have the policy ID
`65219540a251e4285dc5c67f61971d2ae07415a5a9fe5ff91857d0edd4baacde` and the address

```
tutest1rjc6ekq7zzvxp76t9v3egqdehps85pcewr8c0sfgunqswnn40yv62pwkxcqp67ry6md5xw58tpkdf5u6cymkt33u
```

| Step | Who | Result |
|---|---|---|
| Pay 0.019 TAZ to the address | The previous run's Alice devtool wallet (its 0.0198 TAZ shielded first, `cddf6fd3...`), over Tor | `1a0e3ddf88736db0d49b011dc501fc6a22ec5c29df4d4ad5c39d783d7cac0c45`, height 4,761,804 |
| `propose` | Bob | Proposal `48e37e5e...`: 0.0188 TAZ to `tmCzcfua...` (the previous run's recipient), fee 20,000 zatoshis |
| `sign` | Alice | Signed copy to all |
| `finalize` | Carol | Refused: "the proposal has 1 of 2 signatures" |
| `sign` | Carol | Signed copy to all |
| `finalize` | Bob | `8990a0f13962223ed7f7299f4c1a4b8edc4017c6b427407c3f54ec867ffdb027`, height 4,761,814 |

Both transactions are version 7 (9,247 and 15,895 bytes); the cipherscan API reports both
as `confirmed` and `isCanonical: true`. From `propose` to `finalize` it took three and a
half minutes; `sign` ran with `--yes`, because a script drove it. The attacks were not
repeated on Testnet.

**Wire version 3, before REVIEW-M2.md, 2026-12-18.** Fresh devtool wallets, identities and homes; no `--no-tor`.
Three processes set up a 2-of-3 wallet through the Mumbai Post server, each with its own Tor
client, in 6 min 47 s, wallet and identity creation included. Each holds Ready statements
from all three over the same acknowledgements; none caught, refused or rejected anything.
All have the policy ID
`a7e7a6e644db57418f2138d0fe4bcaa64afb891498760dba8f5c4075d7085e3d` and the address

```
tutest1msa9rw077q82eaj8pxh9qk0ve8fu2g65xjfe6zn3sxklyemgrr3v7ap7jrtezkt8mmn5sep0p70nhc649surq89w
```

| Step | Who | Result |
|---|---|---|
| Pay 0.02 TAZ to the address | The version 2 run's Alice devtool wallet, over Tor | `66041ae9e82d4b4c2ed8744548bd7454dd9b388057728c6951780217349a55b7`, height 4,759,360 |
| `propose` | Bob | Proposal `349270b2...`: 0.0198 TAZ to Alice's new transparent address, fee 20,000 zatoshis |
| `sign` | Alice | Signed copy to all |
| `finalize` | Carol | Refused: "the proposal has 1 of 2 signatures" |
| `sign` | Carol | Signed copy to all |
| `finalize` | Bob | `8fe6c9f78afed5353c1872208fe91d031613e941be105a105cb8abebc60a0442`, height 4,759,366 |

Both transactions are version 7 (9,247 and 15,895 bytes). The cipherscan API
(`api.testnet.cipherscan.app/api/tx/<txid>`) reports both as `confirmed` and
`isCanonical: true`. From `propose` to `finalize` it took two minutes; `sign` ran with
`--yes`, because a script drove it. The attacks were not repeated on Testnet.

The funding wallet was made by the devtool of PR #283 before its merge, on a librustzcash
git revision. The merged devtool could read it only after `wallet upgrade`, which migrated
its database to the released crates.

**Wire version 2, 2026-12-18**, against devtool PR #283 before its merge. Fresh devtool wallets, identities and homes; no `--no-tor`.
Three processes set up a 2-of-3 wallet through the Mumbai Post server, each with its own Tor
client, in 7 min 9 s. Each holds Ready statements from all three over the same
acknowledgements, and none caught or refused anyone. All have the policy ID
`cfc5d39745ba76870394189d2687f423807d48f9d059f4bfade17852ab21050b` and the address

```
tutest1jr5fxgwh6ecpjv0cz4jpadqw3gqgkntj7t6r472e4cp74936mdn0edmpnp9vrns2pu007u6u643syx8z5yz3clju
```

| Step | Who | Result |
|---|---|---|
| Faucet, 0.125 TAZ | Valar, to Alice's devtool wallet | `dfd84120fecc3a5b8ada25d638ebfb024f2cc17a2701f46df959c8533386588f` |
| Pay 0.1 TAZ to the address | Alice's devtool wallet, over Tor | `921eec8edfa1471762c35565fb524eb10ded9dafd591ec90be31344873f7de5f`, height 4,758,386 |
| `propose` | Bob | Proposal `da64c08d...`: 0.0998 TAZ to Alice's transparent address, fee 20,000 zatoshis |
| `sign` | Alice | Signed copy to all |
| `finalize` | Carol | Refused: "the proposal has 1 of 2 signatures" |
| `sign` | Carol | Signed copy to all |
| `finalize` | Bob | `dbb7b992e3f328be67487cb859dd371521e38a72ac86948872c70f51fd0a4067`, height 4,758,407 |

Both transactions are version 7 (9,247 and 15,895 bytes). testnet.cipherscan.app shows both
as confirmed and canonical. From `propose` to `finalize` it took four minutes. `sign` ran with
`--yes`, because a script drove it. The attacks were not repeated on Testnet.

**M1 Tor path verified on testnet.** devtool printed "Connecting to testnet.zec.rocks:443 over
Tor" for `wallet init` and `sync`; `send` ran with `--connection tor` too. Cosign shows devtool's output only when it fails,
so a second `propose` after the spend was used as a probe: it failed with "no unspent coin",
and the devtool output it showed begins with that same line. The wallets were set up without
`--no-tor`, so `propose` and `finalize --broadcast` ran with `--connection=tor`.

The milestone 1 run (wire version 1, 2026-12-17) spent
`0f05ac8eaa85b9eec73a5ae6cccf7317d1c992444a713f0a01e3479f8e4ed42a` at height 4,755,319.

**Getting test coins.** Use https://faucet.testnet.valargroup.dev (0.125 TAZ a day, pays
Unified Addresses). On 2026-12-17 fauzec.com was on another chain since the NU8 split: it
reported its payment as confirmed at height 4,747,295, but that transaction is not on the
chain that `testnet.zec.rocks` and the explorer follow. Send the coins to a devtool wallet, then
to the `tutest1` address with `wallet send`, and run the commands that `scripts/testnet.sh`
prints.
