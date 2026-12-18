//! Hybrid post-quantum encryption of frames. SPEC.md section 5.1.
//!
//! Each signed frame is encrypted to its recipient alone: a fresh X-Wing
//! encapsulation (X25519 and ML-KEM-768, draft-connolly-cfrg-xwing-kem) to the
//! KEM key on the recipient's card, then HKDF-SHA-256 to a ChaCha20-Poly1305
//! key and nonce, with a label that names the wire version, the network, the
//! session, the policy, the sender, the recipient, the sequence number and the
//! chunk. A reader needs both the X25519 and the ML-KEM shared secret: X-Wing's
//! combiner hashes both.
//!
//! The frame is signed first and encrypted second, and the signature covers
//! the recipient. So a recipient that decrypts a frame cannot pass it on to
//! another cosigner as if it had been sent to that one: the encryption would
//! be to the wrong key, the label would name the wrong recipient, and the
//! signed header inside would too.
//!
//! This module is the only one that uses the KEM, HKDF and AEAD crates, as
//! [`crate::composite`] is for the signature crates.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use sha2::Sha256;
use x_wing::{Decapsulate, KeyExport, TryKeyInit};
use zeroize::Zeroizing;

use crate::composite::OsRandomFailed;
use crate::frame::{Frame, Header, VERSION};
use crate::identity::{Card, Fingerprint, Identity};
use crate::wire::{hash, Reader};

/// An X-Wing encapsulation key: `pk_M[1184] || pk_X[32]`.
pub const KEM_PUBLIC_KEY_LEN: usize = x_wing::ENCAPSULATION_KEY_SIZE;
/// An X-Wing decapsulation key: the 32-byte seed of both halves.
pub const KEM_SECRET_LEN: usize = x_wing::DECAPSULATION_KEY_SIZE;
/// An X-Wing ciphertext: `ct_M[1088] || ct_X[32]`.
pub const KEM_CIPHERTEXT_LEN: usize = x_wing::CIPHERTEXT_SIZE;
const TAG_LEN: usize = 16;

/// `ZCSE`: an encrypted frame.
const MAGIC: [u8; 4] = *b"ZCSE";
/// The magic of a frame that is not encrypted. Version 2 sent these to Post.
const PLAIN_MAGIC: [u8; 4] = *b"ZCSG";

/// The cleartext header: magic, version, network, session, policy, sender,
/// recipient, seq and index.
const HEADER_LEN: usize = 4 + 1 + 1 + 4 * 32 + 8 + 2;
/// What encryption adds to a frame.
pub const OVERHEAD: usize = HEADER_LEN + KEM_CIPHERTEXT_LEN + TAG_LEN;

/// The HKDF label, in front of the cleartext header.
const KEY_LABEL: &[u8] = b"zunker-cosign/v3/frame-key";
/// The personalization that binds the KEM ciphertext and the recipient's key.
const BIND_PERSONAL: &[u8; 16] = b"ZCosignKemBind_3";
/// The signature context of a KEM key on a card.
pub(crate) const KEM_KEY_CONTEXT: &[u8] = b"zunker-cosign/v3/kem-key";

/// A KEM public key, as it is on a card.
#[derive(Clone)]
pub struct KemPublicKey {
    key: x_wing::EncapsulationKey,
    bytes: Box<[u8; KEM_PUBLIC_KEY_LEN]>,
}

impl KemPublicKey {
    /// From `pk_M || pk_X`. `None` for a wrong length, or an ML-KEM key that
    /// fails the check of FIPS 203, section 7.2.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let bytes: Box<[u8; KEM_PUBLIC_KEY_LEN]> = Box::new(bytes.try_into().ok()?);
        let key = x_wing::EncapsulationKey::new_from_slice(&bytes[..]).ok()?;
        Some(KemPublicKey { key, bytes })
    }

    /// `pk_M || pk_X`.
    pub fn as_bytes(&self) -> &[u8; KEM_PUBLIC_KEY_LEN] {
        &self.bytes
    }

    /// A fresh encapsulation from the operating system's randomness.
    fn encapsulate(&self) -> Result<(x_wing::Ciphertext, Zeroizing<[u8; 32]>), OsRandomFailed> {
        let mut randomness = Zeroizing::new([0u8; x_wing::ENCAPSULATION_RANDOMNESS_SIZE]);
        getrandom::fill(randomness.as_mut()).map_err(|_| OsRandomFailed)?;
        let (ct, ss) = self.key.encapsulate_deterministic(&(*randomness).into());
        Ok((ct, Zeroizing::new(ss.into())))
    }
}

impl std::fmt::Debug for KemPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KemPublicKey({})", hex::encode(&self.bytes[..8]))
    }
}

/// A KEM secret key. Its seed is wiped on drop.
pub struct KemSecretKey {
    key: x_wing::DecapsulationKey,
    public: KemPublicKey,
}

impl KemSecretKey {
    /// A fresh key from the operating system's randomness.
    pub fn generate() -> Result<Self, OsRandomFailed> {
        let mut seed = Zeroizing::new([0u8; KEM_SECRET_LEN]);
        getrandom::fill(seed.as_mut()).map_err(|_| OsRandomFailed)?;
        Ok(Self::from_bytes(&seed))
    }

    /// From the 32-byte seed. Every seed is a key.
    pub fn from_bytes(seed: &[u8; KEM_SECRET_LEN]) -> Self {
        let key = x_wing::DecapsulationKey::from(*seed);
        let public =
            KemPublicKey::from_bytes(&x_wing::Decapsulator::encapsulation_key(&key).to_bytes())
                .expect("a derived key is valid");
        KemSecretKey { key, public }
    }

    /// The seed. Secret.
    pub fn to_bytes(&self) -> Zeroizing<[u8; KEM_SECRET_LEN]> {
        Zeroizing::new(*self.key.as_bytes())
    }

    /// The public key.
    pub fn public_key(&self) -> &KemPublicKey {
        &self.public
    }

    fn decapsulate(&self, ct: &[u8; KEM_CIPHERTEXT_LEN]) -> Zeroizing<[u8; 32]> {
        let ct = x_wing::Ciphertext::from(*ct);
        Zeroizing::new(self.key.decapsulate(&ct).into())
    }
}

/// Why a frame could not be encrypted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EncryptError {
    /// Not a frame of this version.
    #[error("not a frame of wire version {VERSION}")]
    NotAFrame,
    /// The card is not the frame's recipient.
    #[error("the frame is for another cosigner than this card")]
    WrongCard,
    /// Randomness failed.
    #[error(transparent)]
    Random(#[from] OsRandomFailed),
}

/// Why an encrypted frame was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DecryptError {
    /// A message of an earlier wire version, which this one does not read.
    #[error("a message of wire version {0} arrived, but this Cosign speaks only version {VERSION}; the sender must update and set the wallet up again")]
    OldVersion(u8),
    /// Not an encrypted frame of any known version, or of the wrong length.
    #[error("a message that is not an encrypted frame arrived")]
    Malformed,
    /// Encrypted to another cosigner.
    #[error("an encrypted frame for another cosigner arrived")]
    NotForMe,
    /// The authentication tag did not verify: changed on the way, encrypted
    /// to another key, or under another label.
    #[error("an encrypted frame did not decrypt: it was changed, or encrypted to another key")]
    Decrypt,
    /// The frame inside is malformed, or its signed header is not the
    /// cleartext header.
    #[error("an encrypted frame holds a frame with other header fields than its own")]
    Mismatch,
}

/// The cleartext header of an encrypted frame: everything its label binds.
fn header_bytes(h: &Header) -> [u8; HEADER_LEN] {
    let mut out = [0u8; HEADER_LEN];
    let mut at = 0;
    for part in [
        &MAGIC[..],
        &[VERSION, h.network.to_byte()],
        &h.session.0,
        &h.policy.0,
        &h.sender.0,
        &h.recipient.0,
        &h.seq.to_le_bytes(),
        &h.index.to_le_bytes(),
    ] {
        out[at..at + part.len()].copy_from_slice(part);
        at += part.len();
    }
    debug_assert_eq!(at, HEADER_LEN);
    out
}

/// The AEAD key and nonce: HKDF-SHA-256 with the X-Wing shared secret as the
/// input key material, a salt that binds the KEM ciphertext and the
/// recipient's KEM key, and an info that binds the cleartext header.
fn derive(
    ss: &[u8; 32],
    header: &[u8; HEADER_LEN],
    ct: &[u8],
    recipient_key: &KemPublicKey,
) -> (ChaCha20Poly1305, [u8; 12]) {
    let salt = hash(BIND_PERSONAL, &[ct, recipient_key.as_bytes()]);
    let mut info = Vec::with_capacity(KEY_LABEL.len() + HEADER_LEN);
    info.extend_from_slice(KEY_LABEL);
    info.extend_from_slice(header);
    let mut okm = Zeroizing::new([0u8; 44]);
    hkdf::Hkdf::<Sha256>::new(Some(&salt), ss)
        .expand(&info, okm.as_mut())
        .expect("44 bytes is a valid HKDF-SHA-256 length");
    let key = ChaCha20Poly1305::new_from_slice(&okm[..32]).expect("32 bytes");
    let nonce: [u8; 12] = okm[32..].try_into().expect("12 bytes");
    (key, nonce)
}

/// Encrypts a signed frame to its recipient, whose card is `to`.
pub fn encrypt(to: &Card, frame: &[u8]) -> Result<Vec<u8>, EncryptError> {
    let parsed = Frame::parse(frame).ok_or(EncryptError::NotAFrame)?;
    if parsed.header.recipient != to.fingerprint() {
        return Err(EncryptError::WrongCard);
    }
    let header = header_bytes(&parsed.header);
    let (ct, ss) = to.kem_key().encapsulate()?;
    Ok(seal(&header, &ct, &ss, to.kem_key(), frame))
}

/// `header || ct || ChaCha20-Poly1305(frame)`, under the key that `ss`, `ct`,
/// the recipient's KEM key and `header` give.
fn seal(
    header: &[u8; HEADER_LEN],
    ct: &[u8],
    ss: &[u8; 32],
    recipient_key: &KemPublicKey,
    frame: &[u8],
) -> Vec<u8> {
    let (aead, nonce) = derive(ss, header, ct, recipient_key);
    let mut aad = Vec::with_capacity(HEADER_LEN + KEM_CIPHERTEXT_LEN);
    aad.extend_from_slice(header);
    aad.extend_from_slice(ct);
    let sealed = aead
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: frame,
                aad: &aad,
            },
        )
        .expect("a frame is far below ChaCha20-Poly1305's limit");
    let mut out = aad;
    out.extend_from_slice(&sealed);
    out
}

/// The cleartext header of an encrypted frame, parsed.
struct Clear {
    version: u8,
    network: u8,
    session: [u8; 32],
    policy: [u8; 32],
    sender: [u8; 32],
    recipient: Fingerprint,
    seq: u64,
    index: u16,
}

fn parse_clear(bytes: &[u8]) -> Option<Clear> {
    let mut r = Reader::new(bytes);
    (r.array()? == MAGIC).then_some(())?;
    Some(Clear {
        version: r.u8()?,
        network: r.u8()?,
        session: r.array()?,
        policy: r.array()?,
        sender: r.array()?,
        recipient: Fingerprint(r.array()?),
        seq: r.u64()?,
        index: r.u16()?,
    })
}

/// Decrypts a frame that arrived for `me`, and returns the signed frame
/// inside. Its signature is not checked here: the session does that.
pub fn decrypt(me: &Identity, bytes: &[u8]) -> Result<Vec<u8>, DecryptError> {
    if let Some(rest) = bytes.strip_prefix(&PLAIN_MAGIC) {
        // Versions 1 and 2 sent signed frames without this layer.
        return Err(match rest.first() {
            Some(&v) if v < VERSION => DecryptError::OldVersion(v),
            _ => DecryptError::Malformed,
        });
    }
    let clear = parse_clear(bytes).ok_or(DecryptError::Malformed)?;
    if clear.version != VERSION {
        return Err(if clear.version < VERSION {
            DecryptError::OldVersion(clear.version)
        } else {
            DecryptError::Malformed
        });
    }
    if bytes.len() <= OVERHEAD || bytes.len() > crate::frame::MAX_SEALED {
        return Err(DecryptError::Malformed);
    }
    if clear.recipient != me.card().fingerprint() {
        return Err(DecryptError::NotForMe);
    }
    let (header, rest) = bytes.split_at(HEADER_LEN);
    let header: &[u8; HEADER_LEN] = header.try_into().expect("split there");
    let (ct, sealed) = rest.split_at(KEM_CIPHERTEXT_LEN);
    let ct: &[u8; KEM_CIPHERTEXT_LEN] = ct.try_into().expect("split there");
    let ss = me.kem().decapsulate(ct);
    let (aead, nonce) = derive(&ss, header, ct, me.kem().public_key());
    let frame = aead
        .decrypt(
            (&nonce).into(),
            Payload {
                msg: sealed,
                aad: &bytes[..HEADER_LEN + KEM_CIPHERTEXT_LEN],
            },
        )
        .map_err(|_| DecryptError::Decrypt)?;
    // The signed header inside must say exactly what the label bound.
    let inner = Frame::parse(&frame).ok_or(DecryptError::Mismatch)?;
    let h = &inner.header;
    let same = h.network.to_byte() == clear.network
        && h.session.0 == clear.session
        && h.policy.0 == clear.policy
        && h.sender.0 == clear.sender
        && h.recipient == clear.recipient
        && h.seq == clear.seq
        && h.index == clear.index;
    if !same {
        return Err(DecryptError::Mismatch);
    }
    Ok(frame)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{seal as sign, Envelope, Network};
    use crate::message::Kind;
    use crate::session::{PolicyId, SessionId};
    use ml_kem::{EncapsulationKey, MlKem768};

    /// A signed frame from `from` to `to`.
    fn frame(from: &Identity, to: &Identity, seq: u64) -> Vec<u8> {
        let envelope = Envelope {
            kind: Kind::KeyBatch,
            network: Network::Regtest,
            session: SessionId([5; 32]),
            policy: PolicyId::NONE,
            recipient: to.card().fingerprint(),
            seq,
            created: 0,
        };
        sign(from, &envelope, b"a key batch").unwrap().remove(0)
    }

    fn three() -> [Identity; 3] {
        ["Alice", "Bob", "Carol"].map(|n| Identity::generate(n).unwrap())
    }

    #[test]
    fn a_frame_decrypts_for_its_recipient_only() {
        let [alice, bob, carol] = three();
        let plain = frame(&alice, &bob, 1);
        let sealed = encrypt(bob.card(), &plain).unwrap();
        assert_eq!(sealed.len(), plain.len() + OVERHEAD);
        assert_eq!(decrypt(&bob, &sealed), Ok(plain.clone()));
        assert_eq!(decrypt(&carol, &sealed), Err(DecryptError::NotForMe));
        // Every encryption is a fresh encapsulation.
        let again = encrypt(bob.card(), &plain).unwrap();
        assert_ne!(again[HEADER_LEN..], sealed[HEADER_LEN..]);
        // A card is used only for the frame's own recipient.
        assert_eq!(encrypt(carol.card(), &plain), Err(EncryptError::WrongCard));
        assert_eq!(encrypt(bob.card(), b"ZCSG"), Err(EncryptError::NotAFrame));
    }

    /// A changed bit anywhere fails: the cleartext header (bound by the label
    /// and as associated data), either half of the KEM ciphertext, the
    /// encrypted frame and the tag.
    #[test]
    fn tampering_with_either_half_of_the_ciphertext_fails() {
        let [alice, bob, _] = three();
        let sealed = encrypt(bob.card(), &frame(&alice, &bob, 1)).unwrap();
        let ct_m = HEADER_LEN..HEADER_LEN + 1088;
        let ct_x = HEADER_LEN + 1088..HEADER_LEN + KEM_CIPHERTEXT_LEN;
        let mut checked = 0;
        for i in (0..sealed.len()).filter(|i| *i < HEADER_LEN + KEM_CIPHERTEXT_LEN || i % 7 == 0) {
            let mut bad = sealed.clone();
            bad[i] ^= 0x40;
            let got = decrypt(&bob, &bad);
            assert!(got.is_err(), "byte {i}");
            if ct_m.contains(&i) || ct_x.contains(&i) || i >= HEADER_LEN + KEM_CIPHERTEXT_LEN {
                assert_eq!(got, Err(DecryptError::Decrypt), "byte {i}");
            }
            checked += 1;
        }
        assert!(checked > HEADER_LEN + KEM_CIPHERTEXT_LEN);
        // The halves swapped for those of another encapsulation to the same key.
        let other = encrypt(bob.card(), &frame(&alice, &bob, 1)).unwrap();
        for half in [ct_m, ct_x] {
            let mut bad = sealed.clone();
            bad[half.clone()].copy_from_slice(&other[half]);
            assert_eq!(decrypt(&bob, &bad), Err(DecryptError::Decrypt));
        }
        // Shortened or lengthened.
        assert!(decrypt(&bob, &sealed[..sealed.len() - 1]).is_err());
        assert!(decrypt(&bob, &[&sealed[..], &[0]].concat()).is_err());
        assert_eq!(
            decrypt(&bob, &sealed[..OVERHEAD]),
            Err(DecryptError::Malformed)
        );
    }

    /// A recipient that decrypted a frame cannot re-address it: under a
    /// cleartext header that names another recipient, the signed header
    /// inside still names the first one.
    #[test]
    fn a_ciphertext_cannot_be_redirected_to_another_recipient() {
        let [alice, bob, carol] = three();
        let to_bob = frame(&alice, &bob, 1);
        let sealed = encrypt(bob.card(), &to_bob).unwrap();
        // The same bytes with Carol named as the recipient: Carol's key does not
        // decapsulate Bob's ciphertext, and the label changed.
        let mut readdressed = sealed.clone();
        let at = 4 + 1 + 1 + 32 * 3;
        readdressed[at..at + 32].copy_from_slice(&carol.card().fingerprint().0);
        assert_eq!(decrypt(&carol, &readdressed), Err(DecryptError::Decrypt));
        // Bob encrypts the frame he got to Carol, under a header naming Carol.
        let mut header = header_bytes(&Frame::parse(&to_bob).unwrap().header);
        header[at..at + 32].copy_from_slice(&carol.card().fingerprint().0);
        let (ct, ss) = carol.card().kem_key().encapsulate().unwrap();
        let forged = seal(&header, &ct, &ss, carol.card().kem_key(), &to_bob);
        assert_eq!(decrypt(&carol, &forged), Err(DecryptError::Mismatch));
        // Or any other field of the label that differs from the signed one.
        for (offset, len) in [(5, 1), (6, 32), (38, 32), (70, 32), (134, 8), (142, 2)] {
            let mut header = header_bytes(&Frame::parse(&to_bob).unwrap().header);
            header[offset] ^= 1;
            let (ct, ss) = bob.card().kem_key().encapsulate().unwrap();
            let forged = seal(&header, &ct, &ss, bob.card().kem_key(), &to_bob);
            assert_eq!(
                decrypt(&bob, &forged),
                Err(DecryptError::Mismatch),
                "{offset} {len}"
            );
        }
    }

    /// There is one mode, and it needs both halves. A ciphertext, a key or a
    /// derivation with only the classical or only the post-quantum part is
    /// rejected; so are messages of wire version 2, which had neither.
    #[test]
    fn a_classical_only_or_post_quantum_only_downgrade_is_impossible() {
        use sha3::{Digest, Sha3_256};
        let [alice, bob, _] = three();
        let plain = frame(&alice, &bob, 1);
        let sealed = encrypt(bob.card(), &plain).unwrap();
        let (header, rest) = sealed.split_at(HEADER_LEN);
        let header: [u8; HEADER_LEN] = header.try_into().unwrap();
        let (ct, body) = rest.split_at(KEM_CIPHERTEXT_LEN);
        // A ciphertext with one half only.
        for half in [&ct[..1088], &ct[1088..]] {
            let short = [&header[..], half, body].concat();
            assert!(decrypt(&bob, &short).is_err());
        }
        // A key with one half only, or with one half emptied, is no card key.
        let pk = bob.kem().public_key().as_bytes();
        assert!(KemPublicKey::from_bytes(&pk[..1184]).is_none());
        assert!(KemPublicKey::from_bytes(&pk[1184..]).is_none());
        // A sender that derives the key from one shared secret alone, as a
        // downgraded implementation would, is not understood.
        let eseed = [3u8; 64];
        let (ct, _) = bob
            .kem()
            .public_key()
            .key
            .encapsulate_deterministic(&eseed.into());
        let ek_m = EncapsulationKey::<MlKem768>::new_from_slice(&pk[..1184]).unwrap();
        let (_, ss_m) = ek_m.encapsulate_deterministic(&eseed[..32].try_into().unwrap());
        let esk = x25519_dalek::StaticSecret::from(<[u8; 32]>::try_from(&eseed[32..]).unwrap());
        let ss_x = esk.diffie_hellman(&x25519_dalek::PublicKey::from(
            <[u8; 32]>::try_from(&pk[1184..]).unwrap(),
        ));
        let one_half = |m: &[u8], x: &[u8]| -> [u8; 32] {
            let mut h = Sha3_256::new();
            for part in [m, x, &ct[1088..], &pk[1184..], br"\.//^\".as_slice()] {
                h.update(part);
            }
            h.finalize().into()
        };
        for ss in [
            one_half(&[0; 32], ss_x.as_bytes()),
            one_half(&ss_m, &[0; 32]),
            *ss_x.as_bytes(),
            <[u8; 32]>::try_from(&ss_m[..]).unwrap(),
        ] {
            let forged = seal(&header, &ct, &ss, bob.kem().public_key(), &plain);
            assert_eq!(decrypt(&bob, &forged), Err(DecryptError::Decrypt));
        }
        let both = one_half(&ss_m, ss_x.as_bytes());
        let honest = seal(&header, &ct, &both, bob.kem().public_key(), &plain);
        assert_eq!(decrypt(&bob, &honest), Ok(plain.clone()));
        // Version 2 sent the signed frame itself; an encrypted frame with
        // version 2 does not exist, and is refused the same way.
        let mut v2 = plain.clone();
        v2[4] = 2;
        assert_eq!(decrypt(&bob, &v2), Err(DecryptError::OldVersion(2)));
        let mut v2 = sealed.clone();
        v2[4] = 2;
        assert_eq!(decrypt(&bob, &v2), Err(DecryptError::OldVersion(2)));
        assert!(DecryptError::OldVersion(2)
            .to_string()
            .contains("wire version 2"));
        // A signed frame of this version without the encryption is refused too.
        assert_eq!(decrypt(&bob, &plain), Err(DecryptError::Malformed));
    }

    fn hex_of(v: &serde_json::Value, k: &str) -> Vec<u8> {
        hex::decode(v[k].as_str().unwrap()).unwrap()
    }

    /// The test vectors of draft-connolly-cfrg-xwing-kem: key generation from
    /// a seed, encapsulation from given randomness (through the very function
    /// that [`encrypt`] calls), and decapsulation.
    #[test]
    fn x_wing_draft_vectors() {
        let json: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/xwing-draft.json")).unwrap();
        let cases = json["vectors"].as_array().unwrap();
        assert_eq!(cases.len(), 3);
        for case in cases {
            let seed: [u8; 32] = hex_of(case, "seed").try_into().unwrap();
            assert_eq!(hex_of(case, "sk"), seed);
            let sk = KemSecretKey::from_bytes(&seed);
            assert_eq!(&sk.public_key().as_bytes()[..], hex_of(case, "pk"));
            let pk = KemPublicKey::from_bytes(&hex_of(case, "pk")).unwrap();
            let eseed: [u8; 64] = hex_of(case, "eseed").try_into().unwrap();
            let (ct, ss) = pk.key.encapsulate_deterministic(&eseed.into());
            assert_eq!(&ct[..], hex_of(case, "ct"));
            assert_eq!(&ss[..], hex_of(case, "ss"));
            let ct: [u8; KEM_CIPHERTEXT_LEN] = hex_of(case, "ct").try_into().unwrap();
            assert_eq!(&sk.decapsulate(&ct)[..], hex_of(case, "ss"));
        }
    }

    /// NIST ACVP vectors for ML-KEM-768 (FIPS 203), for the `ml-kem` crate
    /// that X-Wing builds on: key generation, encapsulation, decapsulation
    /// (with implicit rejection of modified ciphertexts), and the checks of
    /// encapsulation and decapsulation keys.
    #[test]
    #[allow(deprecated)] // the expanded key form, which ACVP uses
    fn nist_acvp_ml_kem_768_vectors() {
        use ml_kem::{DecapsulationKey, ExpandedKeyEncoding, Seed, B32};
        let json: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/nist-acvp-mlkem768.json")).unwrap();
        let group = |k: &str| json[k].as_array().unwrap().clone();

        let cases = group("keyGen");
        assert_eq!(cases.len(), 10);
        for case in &cases {
            let mut seed = Seed::default();
            seed[..32].copy_from_slice(&hex_of(case, "d"));
            seed[32..].copy_from_slice(&hex_of(case, "z"));
            let dk = DecapsulationKey::<MlKem768>::from_seed(seed);
            let id = &case["tcId"];
            assert_eq!(
                &dk.encapsulation_key().to_bytes()[..],
                hex_of(case, "ek"),
                "keyGen {id}"
            );
            assert_eq!(
                &dk.to_expanded_bytes()[..],
                hex_of(case, "dk"),
                "keyGen {id}"
            );
        }

        let cases = group("encapsulation");
        assert_eq!(cases.len(), 10);
        for case in &cases {
            let ek = EncapsulationKey::<MlKem768>::new_from_slice(&hex_of(case, "ek")).unwrap();
            let m = B32::try_from(&hex_of(case, "m")[..]).unwrap();
            let (c, k) = ek.encapsulate_deterministic(&m);
            let id = &case["tcId"];
            assert_eq!(&c[..], hex_of(case, "c"), "encapsulation {id}");
            assert_eq!(&k[..], hex_of(case, "k"), "encapsulation {id}");
        }

        // A modified ciphertext gives the implicit-rejection key, which ACVP
        // lists as the expected `k`; "testPassed" says which case is which.
        let cases = group("decapsulation");
        assert_eq!(cases.len(), 10);
        let mut modified = 0;
        for case in &cases {
            let dk = DecapsulationKey::<MlKem768>::from_expanded_bytes(
                &hex_of(case, "dk")[..].try_into().unwrap(),
            )
            .unwrap();
            let c = ml_kem::ml_kem_768::Ciphertext::try_from(&hex_of(case, "c")[..]).unwrap();
            let k = dk.decapsulate(&c);
            assert_eq!(&k[..], hex_of(case, "k"), "decapsulation {}", case["tcId"]);
            modified += usize::from(!case["testPassed"].as_bool().unwrap());
        }
        assert_eq!(modified, 5);

        let cases = group("encapsulationKeyCheck");
        assert_eq!(cases.len(), 10);
        for case in &cases {
            let ek = hex_of(case, "ek");
            let valid = EncapsulationKey::<MlKem768>::new_from_slice(&ek).is_ok();
            let expected = case["testPassed"].as_bool().unwrap();
            assert_eq!(
                valid, expected,
                "encapsulationKeyCheck {} {}",
                case["tcId"], case["reason"]
            );
            // The same check guards the ML-KEM half of a card's KEM key.
            let mut card_key = ek.clone();
            card_key.extend_from_slice(&[9; 32]);
            assert_eq!(KemPublicKey::from_bytes(&card_key).is_some(), expected);
        }

        let cases = group("decapsulationKeyCheck");
        assert_eq!(cases.len(), 10);
        for case in &cases {
            let valid = DecapsulationKey::<MlKem768>::from_expanded_bytes(
                &hex_of(case, "dk")[..].try_into().unwrap(),
            )
            .is_ok();
            let expected = case["testPassed"].as_bool().unwrap();
            assert_eq!(
                valid, expected,
                "decapsulationKeyCheck {} {}",
                case["tcId"], case["reason"]
            );
        }
    }

    /// The key depends on both halves: an X25519 secret alone, or an ML-KEM
    /// secret alone, gives another key. This is the combiner of X-Wing,
    /// `SHA3-256(ss_M || ss_X || ct_X || pk_X || label)`, recomputed here
    /// from its parts.
    #[test]
    fn the_shared_secret_needs_both_halves() {
        use sha3::{Digest, Sha3_256};
        let sk = KemSecretKey::generate().unwrap();
        let eseed = [7u8; 64];
        let (ct, ss) = sk.public_key().key.encapsulate_deterministic(&eseed.into());
        let (ct_m, ct_x) = ct.split_at(1088);
        let pk_x = &sk.public_key().as_bytes()[1184..];
        // Recompute both component secrets as the sender did.
        let ek_m =
            EncapsulationKey::<MlKem768>::new_from_slice(&sk.public_key().as_bytes()[..1184])
                .unwrap();
        let (ct_m2, ss_m) = ek_m.encapsulate_deterministic(&eseed[..32].try_into().unwrap());
        assert_eq!(&ct_m2[..], ct_m);
        let esk = x25519_dalek::StaticSecret::from(<[u8; 32]>::try_from(&eseed[32..]).unwrap());
        let ss_x = esk.diffie_hellman(&x25519_dalek::PublicKey::from(
            <[u8; 32]>::try_from(pk_x).unwrap(),
        ));
        let combine = |m: &[u8], x: &[u8]| {
            let mut h = Sha3_256::new();
            for part in [m, x, ct_x, pk_x, br"\.//^\".as_slice()] {
                h.update(part);
            }
            h.finalize().to_vec()
        };
        assert_eq!(combine(&ss_m, ss_x.as_bytes()), ss[..]);
        assert_ne!(combine(&[0; 32], ss_x.as_bytes()), ss[..], "classical only");
        assert_ne!(combine(&ss_m, &[0; 32]), ss[..], "post-quantum only");
    }
}
