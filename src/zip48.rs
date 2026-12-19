//! The ZIP 48 Revision 1 policy hash of a policy that Cosign carries.
//!
//! Cosign carries key batches and policies as opaque byte strings. Their only
//! use in the protocol is the policy hash, which is ZIP 48's *Wallet policy
//! hash*: BLAKE2b-256 with the personalization `ZcashZIP48Policy` over the
//! policy's `Z48P` encoding. SPEC.md section 6.
//!
//! zcash-devtool (at the pinned commit, which is its main) still writes its
//! provisional `ZPQM` version 1 encoding. A `ZPQM` policy holds every field
//! of a `Z48P` policy, so this module re-encodes it as `Z48P` and hashes that.
//! A policy that is already `Z48P` is hashed as it is. The `ZPQM` names, of
//! the wallet and of each cosigner, have no place in `Z48P`; byte-for-byte
//! comparison of the whole policy and the batch digests cover them.

use crate::wire::hash;

/// The `Z48P` header: magic and version 1 as a little-endian `u32`.
const Z48P_HEADER: [u8; 8] = *b"Z48P\x01\x00\x00\x00";
/// The personalization of ZIP 48's Wallet policy hash.
const POLICY_PERSONAL: &[u8; 16] = b"ZcashZIP48Policy";
/// The `ZPQM` header of a version 1 policy, before its network byte.
const ZPQM_POLICY: &[u8; 6] = b"ZPQM\x01\x03";
/// `PQScriptType` of ZIP 48 Revision 1.
const PQ_SCRIPT_TYPE: u32 = 133_273;
/// ZIP 48's number in a `PqKeyOrigin`.
const ZIP_NUMBER: u32 = 48;
/// ZIP 273 format 0, scheme 1 (Bonsai): the only ones `Z48P` version 1 has.
const FORMAT: u8 = 0;
const SCHEME: u8 = 1;
/// The most cosigners (ZIP 48's `MaxCosigners`).
const MAX_COSIGNERS: usize = 20;
/// The length of a Bonsai public key.
const KEY_LEN: usize = 40;
/// The number of key indices, 2^31.
const KEY_INDICES: u64 = 1 << 31;

/// ZIP 48's Wallet policy hash of `policy`, which is `Z48P` or devtool's
/// `ZPQM` version 1. `None` if it is neither, or does not decode.
pub fn policy_hash(policy: &[u8]) -> Option<[u8; 32]> {
    let z48p = if policy.starts_with(&Z48P_HEADER) {
        policy.to_vec()
    } else {
        z48p_of_zpqm(policy)?
    };
    Some(hash(POLICY_PERSONAL, &[&z48p]))
}

/// A cursor over a `ZPQM` message.
struct Zpqm<'a>(&'a [u8]);

impl<'a> Zpqm<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    /// Bitcoin's CompactSize, canonical only.
    fn compact_size(&mut self) -> Option<u64> {
        let first = self.u8()?;
        let (value, min) = match first {
            0xfd => (
                u64::from(u16::from_le_bytes(self.take(2)?.try_into().ok()?)),
                0xfd,
            ),
            0xfe => (u64::from(self.u32()?), 0x1_0000),
            0xff => (
                u64::from_le_bytes(self.take(8)?.try_into().ok()?),
                0x1_0000_0000,
            ),
            small => return Some(u64::from(small)),
        };
        (value >= min).then_some(value)
    }

    /// A name: CompactSize length, then 1 to 32 bytes. Its content is not used.
    fn name(&mut self) -> Option<()> {
        let len = usize::try_from(self.compact_size()?).ok()?;
        ((1..=32).contains(&len)).then_some(())?;
        self.take(len).map(drop)
    }
}

/// ZIP 374's `varint`: unsigned LEB128, shortest form.
fn varint(out: &mut Vec<u8>, mut n: u64) {
    loop {
        let byte = u8::try_from(n & 0x7f).expect("seven bits");
        n >>= 7;
        if n == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

/// Re-encodes a devtool `ZPQM` version 1 policy as `Z48P` version 1.
///
/// ```text
/// policy   = "ZPQM" || 01 || 03 || network[1] || name || required[1] || count[1] || cosigner * count
/// cosigner = name || seed_fingerprint[32] || account[4] || script_type[4] || mode[1]
///         || key_count (CompactSize) || key[40] * key_count
/// ```
///
/// devtool's network byte is 0 for Mainnet, 1 for Testnet and 2 for regtest;
/// `Z48P` has 0 for Mainnet and 1 for both Testnet and regtest. The coin type
/// of each origin follows: 133 on Mainnet, 1 otherwise.
pub fn z48p_of_zpqm(policy: &[u8]) -> Option<Vec<u8>> {
    let mut r = Zpqm(policy.strip_prefix(ZPQM_POLICY)?);
    let (network, coin_type) = match r.u8()? {
        0 => (0u8, 133u64),
        1 | 2 => (1, 1),
        _ => return None,
    };
    r.name()?;
    let required = r.u8()?;
    let count = usize::from(r.u8()?);
    if !(2..=MAX_COSIGNERS).contains(&count) || required == 0 || usize::from(required) > count {
        return None;
    }
    let mut out = Z48P_HEADER.to_vec();
    out.extend_from_slice(&[network, FORMAT, SCHEME, required]);
    varint(&mut out, count as u64);
    for _ in 0..count {
        r.name()?;
        let seed_fingerprint = r.take(32)?;
        let account = r.u32()?;
        if u64::from(account) >= KEY_INDICES || r.u32()? != PQ_SCRIPT_TYPE {
            return None;
        }
        let mode = r.u8()?;
        if mode > 1 {
            return None;
        }
        let keys = r.compact_size()?;
        if keys == 0 || keys > KEY_INDICES {
            return None;
        }
        let keys = r.take(usize::try_from(keys).ok()?.checked_mul(KEY_LEN)?)?;
        // KeyList: Some(PqKeyOrigin) with start 0, then List<[u8; 40]>.
        out.push(1);
        out.extend_from_slice(seed_fingerprint);
        varint(&mut out, u64::from(ZIP_NUMBER));
        varint(&mut out, 5);
        for element in [
            coin_type,
            u64::from(account),
            u64::from(PQ_SCRIPT_TYPE),
            0,
            0,
        ] {
            varint(&mut out, element);
        }
        out.extend_from_slice(&[SCHEME, mode]);
        varint(&mut out, (keys.len() / KEY_LEN) as u64);
        out.extend_from_slice(keys);
    }
    r.0.is_empty().then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ZIP 48, "Encoded wallet policy on Testnet": 223 bytes.
    const ZIP48_EXAMPLE: &str = concat!(
        "5a34385001000000",
        "0100010102",
        "01",
        "0707070707070707070707070707070707070707070707070707070707070707",
        "3005010399910800000100",
        "02",
        "03030303030303030303030303030303030303030303030303030303030303030303030303030303",
        "02020202020202020202020202020202020202020202020202020202020202020202020202020202",
        "01",
        "0606060606060606060606060606060606060606060606060606060606060606",
        "3005010399910800000101",
        "01",
        "01010101010101010101010101010101010101010101010101010101010101010101010101010101",
    );
    const ZIP48_EXAMPLE_HASH: &str =
        "74d66bbbe5e0b6be0f006ffe58de8d5316327a04edc90503e18bbc23d1a15cbb";

    /// The same policy in devtool's `ZPQM` encoding, with names, on `network`.
    fn zpqm_example(network: u8) -> Vec<u8> {
        let mut p = b"ZPQM\x01\x03".to_vec();
        p.push(network);
        p.extend_from_slice(b"\x06Wallet\x01\x02");
        for (name, seed, mode, keys) in [
            (&b"Alice"[..], 7u8, 0u8, &[3u8, 2][..]),
            (&b"Bob"[..], 6, 1, &[1][..]),
        ] {
            p.push(u8::try_from(name.len()).unwrap());
            p.extend_from_slice(name);
            p.extend_from_slice(&[seed; 32]);
            p.extend_from_slice(&3u32.to_le_bytes());
            p.extend_from_slice(&PQ_SCRIPT_TYPE.to_le_bytes());
            p.push(mode);
            p.push(u8::try_from(keys.len()).unwrap());
            for k in keys {
                p.extend_from_slice(&[*k; 40]);
            }
        }
        p
    }

    #[test]
    fn the_zip_48_example_hashes_as_zip_48_says() {
        let z48p = hex::decode(ZIP48_EXAMPLE).unwrap();
        assert_eq!(z48p.len(), 223);
        assert_eq!(hex::encode(policy_hash(&z48p).unwrap()), ZIP48_EXAMPLE_HASH);
    }

    #[test]
    fn a_zpqm_policy_becomes_the_zip_48_encoding() {
        let z48p = hex::decode(ZIP48_EXAMPLE).unwrap();
        for network in [1, 2] {
            let zpqm = zpqm_example(network);
            assert_eq!(z48p_of_zpqm(&zpqm).unwrap(), z48p);
            assert_eq!(hex::encode(policy_hash(&zpqm).unwrap()), ZIP48_EXAMPLE_HASH);
        }
    }

    #[test]
    fn malformed_policies_have_no_hash() {
        let good = zpqm_example(1);
        let mut trailing = good.clone();
        trailing.push(0);
        let mut script = good.clone();
        // The first cosigner's script type.
        let at = 7 + 7 + 2 + 6 + 32 + 4;
        script[at] ^= 1;
        let mut mode = good.clone();
        mode[at + 4] = 2;
        let mut network = good.clone();
        network[6] = 3;
        let mut threshold = good.clone();
        threshold[14] = 3;
        for bad in [
            &good[..good.len() - 1],
            &trailing,
            &script,
            &mode,
            &network,
            &threshold,
            b"ZPQM\x01\x02\x01",
            b"",
        ] {
            assert!(policy_hash(bad).is_none(), "{}", hex::encode(bad));
        }
        // A non-canonical CompactSize.
        let mut wide = good.clone();
        wide.splice(7..8, [0xfd, 6, 0]);
        assert!(z48p_of_zpqm(&wide).is_none());
    }
}
