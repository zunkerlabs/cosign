# Testing

## Results, 2026-12-17

macOS 26 (arm64, 8 cores, 8 GB), Rust 1.100.1, the components of
[scripts/pins.sh](scripts/pins.sh): devtool PR #283 at `23870ea`, librustzcash at
`ce4f4a9`, Post at `d590796`, Zebra v8.0.0 at `55fd7f7`, lightwalletd at `8e77e25`.

| | Result |
|---|---|
| Unit tests | 7 of 7 pass, among them the RFC 10073 vectors and the NIST ACVP ML-DSA-65 vectors |
| Protocol tests (`tests/flow.rs`) | 25 of 25 pass |
| Regtest end to end (`tests/e2e_regtest.py`) | 12 of 12 checks pass, in 5 min 46 s with debug builds (wire version 2) |
| Public Testnet: setup, wire version 2 | **Done**: fresh 2-of-3 with the Ready round, over Tor and the public Post server, in 7 min 9 s |
| Public Testnet: fund and spend, wire version 2 | **Done**: 2 of 3 signed, mined at height 4,758,407 |
| M1 Tor path | **Verified on testnet**: devtool reached lightwalletd over Tor in every step, with no `--no-tor` |
| Clippy with `-D warnings`, rustfmt, rustdoc | Clean |
| Human review of the cryptography | **Not done** |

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
here (`--post-loopback`, which Cosign allows for regtest wallets only).

```
ok   a card that does not match the fingerprint is refused
ok   a policy with a tampered key batch is refused by its owner and by the third cosigner
ok   policies that differ between cosigners are refused by both
ok   a key batch changed in transit is rejected
ok   three concurrent processes set up a 2-of-3 wallet in 29 s
ok   all three show the same address
ok   two payments of 60000000 zatoshis to the wallet are mined
ok   sign shows the payment and the fee, and signs only after a yes
ok   a signature from a non-member is rejected, also under a member's name
ok   replayed messages are rejected
ok   one signature does not make a transaction
ok   two of three cosigners spent two coins; fee 40000 zatoshis; mined as 309940c5...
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
scripts/testnet.sh homes/testnet-v2 <post>/deploy/testnet-servers.json
```

**Wire version 2, 2026-12-18.** Fresh devtool wallets, identities and homes; no `--no-tor`.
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
