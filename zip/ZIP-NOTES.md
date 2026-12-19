# ZIP notes: what remains open

SPEC.md, the code and `draft-zunker-cosigner-channel.md` agree on every byte layout.
`tests/vectors.rs` checks the code against the independent encoder
`tests/vectors/cosign-encoding.py`, and `src/zip48.rs` against ZIP 48's own example policy.

One item remains. It is the draft's only Open issue:

1. **zcash-devtool still writes `ZPQM`.** At its main branch (`8bb1378`, the pinned commit),
   devtool writes its provisional `ZPQM` key batches and policies, not ZIP 48's `Z48B` and
   `Z48P`. Cosign therefore re-encodes each `ZPQM` policy as `Z48P` to compute ZIP 48's
   policy hash, and its devtool binding checks the name inside a `ZPQM` batch against the
   sender's card, because devtool's `accept --confirmed` confirms cosigners by that name.
   Neither is part of the protocol. Both go away once devtool writes the ZIP 48 encodings.
