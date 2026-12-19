# Zunker Cosign

The channel between the cosigners of a post-quantum threshold wallet on Zcash.

[ZIP 48 Revision 1](https://github.com/zcash/zips/pull/1542) defines k-of-n wallets of
Bonsai keys, and [zcash-devtool](https://github.com/zcash/zcash-devtool) implements them
since [PR #283](https://github.com/zcash/zcash-devtool/pull/283) was merged to its main:
setup, addresses, propose, sign, finalize. Between those steps the cosigners have to
exchange key batches, a policy, PCZTs and signed copies. devtool writes these as files and
leaves the exchange to its users, while ZIP 48 requires a channel that authenticates the
sender. Cosign is that channel. It runs devtool, signs what it produces, encrypts it to
each recipient with hybrid post-quantum encryption, and carries it over
[Zunker Post](https://github.com/zunkerlabs/post) mailboxes, through Tor. devtool's own
connection to lightwalletd also goes through Tor, unless you choose `--no-tor`.

## Security status

- **Signatures are post-quantum (hybrid).** Every message carries an ML-DSA-65 and an
  Ed25519 signature (RFC 10073 composite); a forger must break both.
- **Encryption is post-quantum (hybrid), since wire version 3.** Every message is
  encrypted to its recipient alone with X-Wing, which combines X25519 and ML-KEM-768;
  a reader must break both. Someone who records the traffic today and has a quantum
  computer later cannot read the policy, the addresses or the amounts, nor which wallet,
  policy, sender or recipient a message belongs to, nor its number: none of that is outside
  the post-quantum encryption. Each recipient's encryption key is on its card, signed by
  its identity; a key with a degenerate X25519 or ML-KEM half is refused.
- **What stays classical.** Post wraps each message once more in its own X25519
  encryption. Post's own metadata (which mailbox gets a message, its size class, when) is
  protected only by that, or not at all.
- **No forward secrecy yet.** The encryption key on a card is long-term. Whoever later
  copies an identity file can read every recorded message to it. Rotating weekly keys are
  the next step ([DESIGN-NOTES.md](DESIGN-NOTES.md), "Forward secrecy").
- **Unaudited cryptography.** The `x-wing` 0.1.1, `ml-kem` 0.3.8 and `ml-dsa` 0.1.3 crates
  have not been independently audited.
- **Unreviewed.** No human cryptographer has reviewed the protocol or the code, and the
  encryption of version 3 is new. It must be reviewed before anything here is merged,
  published or relied on. See [REVIEW.md](REVIEW.md) and [REVIEW-M2.md](REVIEW-M2.md) for
  the internal adversarial reviews; their findings are fixed.
- **Testnet and regtest only.** There is no Mainnet option.

## What you do, and what it does

Once, out of band: the cosigners swap *cards* (a file, by any means) and tell each other
their *fingerprints* in person or on a call. Everything after that goes through the
channel.

| Command | What happens |
|---|---|
| `identity` | Creates your identity; prints its fingerprint and writes its card |
| `expect` | Lists the cosigners of a wallet you will join, so their messages are kept until you do |
| `init` / `join` | Issues your key batch and sends it to everyone; builds and compares the policy; acknowledges it; records it in devtool once all n acknowledged; says Ready; done when all n said Ready over the same acknowledgements |
| `address` | Shows an address of the wallet |
| `propose` | devtool makes the PCZT; it goes to everyone |
| `sign` | devtool shows the payment and the fee and asks; the signed copy goes to everyone |
| `finalize` | Merges k signed copies and submits the transaction |
| `status` | Fetches messages and shows who sent, acknowledged and signed what, and what was rejected |

## Threat model, in plain words

**What it protects you from**

- **A coordinator that cheats.** The coordinator gets no special trust. Your Cosign builds
  the policy itself, from the key batch each cosigner sent *you*, and refuses the
  coordinator's if one byte differs: a swapped key, a lower threshold, an extra cosigner.
- **Anyone who tells different people different things.** Every cosigner signs the hash
  of the policy it built and the key batches it used, and then signs that it holds the
  same n such acknowledgements (Ready). No address is shown until you hold a Ready from
  all n, all over the same acknowledgements. Two contradicting messages from one cosigner
  are proof: Cosign names it to you and to the others, and no address is ever shown.
  Once the cosigners said Ready, nobody can make the others stop signing.
- **Someone on the network, or the mailbox server.** They cannot read messages, or change,
  forge, replay or redirect them without Cosign rejecting it. They do not see your IP
  address: Post requests go through Tor, and so do devtool's requests to the lightwalletd
  server, unless you set the wallet up with `--no-tor`; then that server sees your IP
  address and which transactions you fetch and send. A setup without Tor fails rather
  than falling back. A server on localhost (regtest) is reached directly.
- **A quantum computer that forges signatures, or reads recorded traffic.** Every message
  needs a valid Ed25519 *and* a valid ML-DSA-65 signature, and is encrypted with both
  X25519 and ML-KEM-768.

**What it does not protect you from**

- **Skipping the fingerprint check.** If you accept a fingerprint that came with the card,
  whoever sent the card can be anyone. Everything else rests on this step.
- **k cosigners that work together.** They can spend; that is what k-of-n means.
- **A compromised computer.** The identity file is stored unencrypted, readable only by
  you. Whoever copies it can speak as you, read your mailbox, and decrypt every message to
  you that they recorded, but cannot spend: your wallet seed stays in devtool.
- **Signing without reading.** `sign` shows every payment. Cosign cannot know whether it
  is the one you meant, and `--yes` skips the question.
- **Recording now, learning traffic patterns later.** Content, wallet, policy, sender,
  recipient and message number are all inside the post-quantum encryption. What is not:
  which mailbox receives how many messages, of which size class, and when. A server sees
  that today; someone who breaks Post's X25519 later learns nothing more of Cosign's.
- **Being blocked.** During the setup any cosigner can stop it, by staying silent or
  contradicting itself (which names it). A server can withhold messages, and anyone who knows your mailbox
  address can use up its hourly quota. `status` lists messages that are missing;
  `status --resend` sends them again.

## Quickstart

You need Rust 1.92 or later. Each cosigner does this on their own machine:

```sh
scripts/build-deps.sh                 # zcash-devtool at the pinned commit, into deps/bin
cargo build
export PATH=$PWD/target/debug:$PWD/deps/bin:$PATH
export ZCASH_DEVTOOL=$PWD/deps/bin/zcash-devtool
export ZUNKER_POST_SERVERS=testnet-servers.json   # from zunkerlabs/post, deploy/

zcash-devtool wallet -w alice.wallet init --name Alice -i alice.key -n test -s testnet.zec.rocks:443
zunker-cosign identity --name Alice --card alice.card
```

Swap the cards. Then read your fingerprint to each other cosigner yourself, and write down
theirs (`$BOB`, `$CAROL`, ...). Agree on the wallet name, the threshold and the number of
keys. Alice coordinates:

```sh
zunker-cosign init --wallet Treasury --threshold 2-of-3 --keys 3 --network test \
  --cosigner bob.card=$BOB --cosigner carol.card=$CAROL \
  --devtool-wallet alice.wallet --devtool-identity alice.key --server testnet.zec.rocks:443
```

It prints a join code. Until Bob joins, his Cosign deletes messages from anyone it does not
know, so he lists the cosigners first:

```sh
zunker-cosign expect --wallet Treasury --cosigner alice.card=$ALICE --cosigner carol.card=$CAROL
```

Then Bob (and Carol, with the names changed) joins:

```sh
zunker-cosign join --wallet Treasury --threshold 2-of-3 --keys 3 --network test \
  --coordinator alice.card=$ALICE --cosigner carol.card=$CAROL --code $CODE \
  --devtool-wallet bob.wallet --devtool-identity bob.key --server testnet.zec.rocks:443
```

All three commands end when the wallet is ready. An interrupted setup continues with
`status --wallet Treasury --wait-ready`. To use the wallet:

```sh
zunker-cosign address  --wallet Treasury                     # names the policy file to back up first
zunker-cosign propose  --wallet Treasury --to tm...          # any cosigner
zunker-cosign sign     --wallet Treasury                     # k cosigners
zunker-cosign finalize --wallet Treasury                     # anyone
```

**Back up the policy file.** The seed alone cannot recover an address.

## Documents

| | |
|---|---|
| [SPEC.md](SPEC.md) | The wire protocol, version 3 |
| [REVIEW.md](REVIEW.md) | The adversarial review of milestone 1, and what was fixed |
| [TESTING.md](TESTING.md) | How to run the tests, and the results |
| [DESIGN-NOTES.md](DESIGN-NOTES.md) | Design choices, next steps, and what should move to devtool, librustzcash or ZIP 48 |
| [scripts/pins.sh](scripts/pins.sh) | Every external component, by commit |

## License

MIT
