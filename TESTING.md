# Testing

## Results, 2026-12-17

macOS 26 (arm64, 8 cores, 8 GB), Rust 1.100.1, the components of
[scripts/pins.sh](scripts/pins.sh): devtool PR #283 at `23870ea`, librustzcash at
`ce4f4a9`, Post at `d590796`, Zebra v8.0.0 at `55fd7f7`, lightwalletd at `8e77e25`.

| | Result |
|---|---|
| Unit tests | 4 of 4 pass, among them the RFC 10073 vectors |
| Protocol tests (`tests/flow.rs`) | 16 of 16 pass |
| Regtest end to end (`tests/e2e_regtest.py`) | 12 of 12 checks pass, in 5 min 28 s with debug builds |
| Public Testnet: setup | **Done**: 2-of-3, over Tor and the public Post server, in 6 min 17 s |
| Public Testnet: fund and spend | **Not done**: needs test coins, see below |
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

After each refused setup, the regtest test also checks that `address`, `propose`, `sign` and
`finalize` all fail. `no_policy_is_usable_before_every_acknowledgement` checks the same for
a setup in which one cosigner stays silent.

**Found by review and fixed:** in a finished wallet, a second, different acknowledgement
from one cosigner made the others refuse the wallet for good, so one dishonest cosigner could
have blocked a 2-of-3. It now ends a setup only. Covered by
`an_acknowledgement_counts_only_for_its_signer_and_content`.

## Public Testnet

`testnet.zec.rocks:443` is reachable and on NU8 (branch `42e13092`, height 4,754,891 at the
time of the run). Its lightwalletd answers for post-quantum addresses: for the new, empty
address `propose` got "no unspent coin". `zcash-testnet.chainsafe.dev:443` answered HTTP 464
to gRPC.

```sh
scripts/testnet.sh homes/testnet <post>/deploy/testnet-servers.json
```

Three processes set up a 2-of-3 wallet through the Mumbai Post server, each with its own Tor
client. All have the policy ID
`3e29bc72598d9d7550d4fad1f97fb256956357c40ea72af2e21c130a14414e0f` and the address

```
tutest1tdsd2899p0gqluc3pk7j5vn0eay8ark9pdquccda5klnuvgf5k9ygx0fa6x038sv9l7nfafj0yau2e9fycr28jwe
```

**What is missing: test coins.** The faucet we could reach (fauzec.com) has a captcha, so a
person has to ask it. Then:

1. If the faucet pays to `tutest1` addresses, send to the address above. Otherwise send to
   Alice's devtool wallet:

   ```
   utest1guucfks5suv0hr7t3mk97hmdqt6yljzg7pary78zawutwr5jg7pxwg4ehswd6jrrkfaz4rqyy3xmm087d55pk2rxr582p7mkct62kx7lr6xmdzm2wl4mcggusr4yxg6lpp3e7g6ap2enz3twajyuma8ywkdv4gu606vdg84qlurqhafpmkkq40hzya7hm2sd6a608w3k7ht429lxwlc
   ```

   and, once that is confirmed, pass it on (more than 40,000 zatoshis, which is the fee of a
   spend with two coins):

   ```sh
   D="deps/bin/zcash-devtool wallet -w homes/testnet/Alice.wallet"
   $D sync -s testnet.zec.rocks:443
   $D send -i homes/testnet/Alice.identity --address <tutest1...> --value 1000000 -s testnet.zec.rocks:443
   ```

2. Run the four commands that `scripts/testnet.sh` prints: `propose`, `sign` twice,
   `finalize`.
