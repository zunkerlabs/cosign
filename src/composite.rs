//! Composite ML-DSA-65 + Ed25519 signatures, `id-MLDSA65-Ed25519-SHA512` of
//! RFC 10073. A signature is valid only if **both** components are.
//!
//! SPEC.md section 3.

use ed25519_dalek::Signer;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Seed};
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

/// RFC 10073, "Prefix, Label, and CTX".
const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
/// The label of `id-MLDSA65-Ed25519-SHA512`. It is also the ML-DSA context.
const LABEL: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";

const MLDSA_PK: usize = 1952;
const MLDSA_SIG: usize = 3309;

/// `mldsaPK || tradPK`.
pub const PUBLIC_KEY_LEN: usize = MLDSA_PK + 32;
/// `mldsaSeed || tradSK`.
pub const SECRET_KEY_LEN: usize = 64;
/// `mldsaSig || tradSig`.
pub const SIGNATURE_LEN: usize = MLDSA_SIG + 64;

/// The operating system's random generator failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the operating system's random generator failed")]
pub struct OsRandomFailed;

/// A composite signing key. Its parts are used for nothing else.
pub struct SigningKey {
    mldsa: Box<ml_dsa::SigningKey<MlDsa65>>,
    ed25519: ed25519_dalek::SigningKey,
    bytes: Zeroizing<[u8; SECRET_KEY_LEN]>,
}

impl SigningKey {
    /// A fresh key from the operating system's randomness.
    pub fn generate() -> Result<Self, OsRandomFailed> {
        let mut bytes = Zeroizing::new([0; SECRET_KEY_LEN]);
        getrandom::fill(bytes.as_mut()).map_err(|_| OsRandomFailed)?;
        Ok(Self::from_bytes(&bytes))
    }

    /// From `mldsaSeed || tradSK`.
    pub fn from_bytes(bytes: &[u8; SECRET_KEY_LEN]) -> Self {
        // Copied only into buffers that are wiped on drop.
        let mut seed: Zeroizing<Seed> = Zeroizing::new(Seed::default());
        seed.copy_from_slice(&bytes[..32]);
        let mut all = Zeroizing::new([0u8; SECRET_KEY_LEN]);
        all.copy_from_slice(bytes);
        let ed: &[u8; 32] = bytes[32..].try_into().expect("32 bytes");
        SigningKey {
            mldsa: Box::new(ml_dsa::SigningKey::from_seed(&seed)),
            ed25519: ed25519_dalek::SigningKey::from_bytes(ed),
            bytes: all,
        }
    }

    /// `mldsaSeed || tradSK`. Secret.
    pub fn to_bytes(&self) -> Zeroizing<[u8; SECRET_KEY_LEN]> {
        self.bytes.clone()
    }

    /// The public key.
    pub fn verifying_key(&self) -> VerifyingKey {
        let mut bytes = Vec::with_capacity(PUBLIC_KEY_LEN);
        bytes.extend_from_slice(&self.mldsa.expanded_key().verifying_key().encode());
        bytes.extend_from_slice(self.ed25519.verifying_key().as_bytes());
        VerifyingKey::from_bytes(&bytes).expect("a generated key is valid")
    }

    /// Signs `message` under the application context `ctx` (at most 255 bytes).
    /// The ML-DSA part is hedged with fresh randomness.
    pub fn sign(&self, ctx: &[u8], message: &[u8]) -> Result<Vec<u8>, OsRandomFailed> {
        let m = representative(ctx, message);
        let mldsa = self
            .mldsa
            .expanded_key()
            .sign_randomized(&m, LABEL, &mut getrandom::SysRng)
            .map_err(|_| OsRandomFailed)?;
        let mut out = Vec::with_capacity(SIGNATURE_LEN);
        out.extend_from_slice(&mldsa.encode());
        out.extend_from_slice(&self.ed25519.sign(&m).to_bytes());
        Ok(out)
    }
}

/// A composite public key.
#[derive(Clone)]
pub struct VerifyingKey {
    mldsa: Box<ml_dsa::VerifyingKey<MlDsa65>>,
    ed25519: ed25519_dalek::VerifyingKey,
    bytes: Vec<u8>,
}

impl VerifyingKey {
    /// From `mldsaPK || tradPK`. `None` for a wrong length, an invalid Ed25519
    /// point, or an Ed25519 point of small order.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != PUBLIC_KEY_LEN {
            return None;
        }
        let (mldsa, ed) = bytes.split_at(MLDSA_PK);
        let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(mldsa).ok()?;
        let ed25519 = ed25519_dalek::VerifyingKey::from_bytes(ed.try_into().ok()?).ok()?;
        if ed25519.is_weak() {
            return None;
        }
        Some(VerifyingKey {
            mldsa: Box::new(ml_dsa::VerifyingKey::decode(&encoded)),
            ed25519,
            bytes: bytes.to_vec(),
        })
    }

    /// `mldsaPK || tradPK`.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Whether both component signatures over `message` are valid under `ctx`.
    pub fn verify(&self, ctx: &[u8], message: &[u8], signature: &[u8]) -> bool {
        if signature.len() != SIGNATURE_LEN {
            return false;
        }
        let (mldsa, ed) = signature.split_at(MLDSA_SIG);
        let Some(mldsa) = EncodedSignature::<MlDsa65>::try_from(mldsa)
            .ok()
            .and_then(|s| ml_dsa::Signature::decode(&s))
        else {
            return false;
        };
        let Ok(ed) = ed25519_dalek::Signature::from_slice(ed) else {
            return false;
        };
        let m = representative(ctx, message);
        self.mldsa.verify_with_context(&m, LABEL, &mldsa)
            && self.ed25519.verify_strict(&m, &ed).is_ok()
    }
}

/// `M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)`.
fn representative(ctx: &[u8], message: &[u8]) -> Vec<u8> {
    let len = u8::try_from(ctx.len()).expect("contexts are short constants of this crate");
    let mut m = Vec::with_capacity(PREFIX.len() + LABEL.len() + 1 + ctx.len() + 64);
    m.extend_from_slice(PREFIX);
    m.extend_from_slice(LABEL);
    m.push(len);
    m.extend_from_slice(ctx);
    m.extend_from_slice(&Sha512::digest(message));
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vector() -> impl Fn(&str) -> Vec<u8> {
        let json: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/vectors/rfc10073-mldsa65-ed25519.json"
        ))
        .unwrap();
        move |k| hex::decode(json[k].as_str().unwrap()).unwrap()
    }

    #[test]
    fn rfc_10073_vectors_verify_and_the_key_derives() {
        let v = vector();
        let sk = SigningKey::from_bytes(&v("sk").try_into().unwrap());
        assert_eq!(sk.verifying_key().as_bytes(), v("pk"));
        let pk = VerifyingKey::from_bytes(&v("pk")).unwrap();
        assert!(pk.verify(b"", &v("m"), &v("s")));
        assert!(pk.verify(&v("ctx"), &v("m"), &v("sWithContext")));
        assert!(!pk.verify(b"", &v("m"), &v("sWithContext")));
        // Ed25519 is deterministic, so our own signature has the same second half.
        let ours = sk.sign(&v("ctx"), &v("m")).unwrap();
        assert_eq!(ours[MLDSA_SIG..], v("sWithContext")[MLDSA_SIG..]);
        assert!(pk.verify(&v("ctx"), &v("m"), &ours));
    }

    #[test]
    fn one_valid_component_is_not_enough() {
        let (a, b) = (
            SigningKey::generate().unwrap(),
            SigningKey::generate().unwrap(),
        );
        let (pk, m) = (a.verifying_key(), b"message".as_slice());
        let (good, other) = (a.sign(b"c", m).unwrap(), b.sign(b"c", m).unwrap());
        assert!(pk.verify(b"c", m, &good));
        let mut bad_ed = good.clone();
        bad_ed[MLDSA_SIG..].copy_from_slice(&other[MLDSA_SIG..]);
        let mut bad_mldsa = good.clone();
        bad_mldsa[..MLDSA_SIG].copy_from_slice(&other[..MLDSA_SIG]);
        assert!(!pk.verify(b"c", m, &bad_ed));
        assert!(!pk.verify(b"c", m, &bad_mldsa));
        assert!(!pk.verify(b"d", m, &good));
        assert!(!pk.verify(b"c", b"massage", &good));
        assert!(!pk.verify(b"c", m, &good[1..]));
    }

    /// NIST ACVP vectors for ML-DSA-65 (FIPS 204): key generation from a seed,
    /// and verification through the external, pure interface with a context,
    /// the one that the composite uses. Most of the verification cases are
    /// invalid signatures or messages, which must fail.
    #[test]
    fn nist_acvp_ml_dsa_65_vectors() {
        let json: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/nist-acvp-mldsa65.json")).unwrap();
        let hex = |v: &serde_json::Value, k: &str| hex::decode(v[k].as_str().unwrap()).unwrap();
        let cases = json["keyGen"].as_array().unwrap();
        assert_eq!(cases.len(), 10);
        for case in cases {
            let seed: Seed = hex(case, "seed")[..].try_into().unwrap();
            let sk = ml_dsa::SigningKey::<MlDsa65>::from_seed(&seed);
            let pk = sk.expanded_key().verifying_key().encode();
            assert_eq!(pk.as_slice(), hex(case, "pk"), "keyGen {}", case["tcId"]);
        }
        let cases = json["sigVer"].as_array().unwrap();
        assert_eq!(cases.len(), 15);
        let mut invalid = 0;
        for case in cases {
            let pk = EncodedVerifyingKey::<MlDsa65>::try_from(&hex(case, "pk")[..]).unwrap();
            let pk = ml_dsa::VerifyingKey::<MlDsa65>::decode(&pk);
            let signature = hex(case, "signature");
            let verified = EncodedSignature::<MlDsa65>::try_from(&signature[..])
                .ok()
                .and_then(|s| ml_dsa::Signature::decode(&s))
                .is_some_and(|s| {
                    pk.verify_with_context(&hex(case, "message"), &hex(case, "context"), &s)
                });
            let expected = case["testPassed"].as_bool().unwrap();
            assert_eq!(
                verified, expected,
                "sigVer {} {}",
                case["tcId"], case["reason"]
            );
            invalid += usize::from(!expected);
        }
        assert_eq!(invalid, 12);
    }
}
