# ZIP notes: where SPEC.md, the code and upstream ZIPs disagree

Found while checking every byte layout for `draft-zunker-cosigner-channel.md`.
No byte layout of SPEC.md sections 3 to 6 differs from the code.
`tests/vectors.rs` checks them against an independent Python encoder.

1. **Policy encoding and hash (upstream ZIP 48).** Cosign hashes devtool's provisional
   `ZPQM` version 1 policy with personalization `ZcashPQMultisigP`. ZIP 48 Revision 1 now
   specifies a `Z48P` encoding and the personalization `ZcashZIP48Policy`.
2. **Key batch encoding (upstream ZIP 48).** Cosign requires a `ZPQM\x01\x02` batch with a
   name, and checks that name against the card. ZIP 48's `Z48B` batch has no name field,
   so this check has no equivalent there.
3. **Network byte.** Cosign uses 1 for Testnet and 2 for regtest. ZIP 48 batches use 1 for
   both Testnet and Regtest, and 0 for Mainnet.
4. **Transport values inside the session hash.** `session` covers the Post payload type
   (`0x5A43`) and a 20-byte zcash-devtool commit. An independent implementation must copy
   both to interoperate, so the session is not transport- or tool-agnostic.
5. **Mailbox in the fingerprint.** The fingerprint covers the mailbox as ASCII, and the
   code requires a testnet Unified Address with an Orchard receiver. SPEC.md does not
   state the encoding or the check.
6. **`kem_epoch`.** SPEC.md says it is 0 in version 3. The code accepts any `u32`.
7. **Limits SPEC.md omits.** The code requires 1 <= k <= n and 1 to 100 keys. It also
   sets exact maximum sizes: PolicyAck `32 + 32n + 3373`, Ready `32 + n(32 + 32n + 3373)
   + 3373`, SignedCopy `32 + 524288`, Status `65 + 200`.
8. **Decrypt errors.** SPEC.md 5.1 step 1 names only versions 1 and 2. The code reports
   `ZCSG` with version 0 as "version 0", and a `ZCSE` version above 3 as malformed.
9. **"No bytes left over" (SPEC.md 5, step 10).** Cosign does not decode KeyBatch, policy
   or PCZT payloads. It checks only the batch prefix and name, and leaves the rest to devtool.
10. **Refuse `policy` field.** SPEC.md allows "the policy, or zero". Neither SPEC.md nor the
    code says what a receiver does with a non-zero value for another policy. It is ignored.
11. **Held frames on another network.** Frames are decrypted under the open wallet's network,
    so frames for a wallet on another network fail to decrypt. They are not held as
    SPEC.md section 7, "Before a join", suggests.
12. **Preamble and section names (ZIP 0).** The request asked for "Type" and "Authors".
    ZIP 0 requires `Category:` and `Owners:` (with an email address, SHOULD), so the draft
    uses those, with no email yet. ZIP 0 names the privacy section "Privacy Implications",
    so the draft uses that name instead of "Privacy Considerations".
