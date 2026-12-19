//! Hybrid post-quantum encryption of frames. SPEC.md section 5.1.
//!
//! Each signed frame is encrypted to its recipient alone: a fresh X-Wing
//! encapsulation (X25519 and ML-KEM-768, draft-connolly-cfrg-xwing-kem) to the
//! KEM key on the recipient's card, then HKDF-SHA-256 to a ChaCha20-Poly1305
//! key and nonce. A reader needs both the X25519 and the ML-KEM shared secret:
//! X-Wing's combiner hashes both.
//!
//! Nothing travels in clear but the magic, the version and the KEM
//! ciphertext. The key is bound only to what the recipient knows before it
//! decrypts: the version, the network, its own fingerprint, the hash of its
//! own KEM key, and the whole ciphertext. Which wallet, policy, sender,
//! sequence number and chunk a frame belongs to is read from the signed
//! header inside, after decryption.
//!
//! The frame is signed first and encrypted second, and the signature covers
//! the recipient. So a recipient that decrypts a frame cannot pass it on to
//! another cosigner as if it had been sent to that one: the encryption would
//! be to the wrong key and bound to the wrong fingerprint, and the signed
//! header inside would name the first recipient.
//!
//! This module is the only one that uses the KEM, HKDF and AEAD crates, as
//! [`crate::composite`] is for the signature crates.

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use x_wing::{Decapsulate, KeyExport, KeyInit, TryKeyInit};
use zeroize::{Zeroize, Zeroizing};

use crate::composite::OsRandomFailed;
use crate::frame::{Frame, Header, Network, VERSION};
use crate::identity::{Card, Fingerprint, Identity};
use crate::wire::hash;

/// An X-Wing encapsulation key: `pk_M[1184] || pk_X[32]`.
pub const KEM_PUBLIC_KEY_LEN: usize = x_wing::ENCAPSULATION_KEY_SIZE;
/// An X-Wing decapsulation key: the 32-byte seed of both halves.
pub const KEM_SECRET_LEN: usize = x_wing::DECAPSULATION_KEY_SIZE;
/// An X-Wing ciphertext: `ct_M[1088] || ct_X[32]`.
pub const KEM_CIPHERTEXT_LEN: usize = x_wing::CIPHERTEXT_SIZE;
const TAG_LEN: usize = 16;
/// The ML-KEM-768 half of a KEM key: `t̂` (3 × 256 coefficients of 12 bits),
/// then the 32-byte seed `ρ`.
const ML_KEM_KEY_LEN: usize = 1184;
const T_HAT_LEN: usize = 1152;
/// The ML-KEM modulus.
const Q: u16 = 3329;

/// `ZCSE`: an encrypted frame.
const MAGIC: [u8; 4] = *b"ZCSE";
/// The magic of a frame that is not encrypted. Version 2 sent these to Post.
const PLAIN_MAGIC: [u8; 4] = *b"ZCSG";

/// What travels in clear in front of the KEM ciphertext: magic and version.
const PREFIX_LEN: usize = 4 + 1;
/// What encryption adds to a frame.
pub const OVERHEAD: usize = PREFIX_LEN + KEM_CIPHERTEXT_LEN + TAG_LEN;
/// What the key is bound to besides the ciphertext: magic, version, network,
/// recipient fingerprint, and the hash of the recipient's KEM key.
const BOUND_LEN: usize = 4 + 1 + 1 + 32 + 32;

/// The HKDF label, in front of the bound fields.
const KEY_LABEL: &[u8] = b"zunker-cosign/v3/frame-key";
/// The personalization of the salt, which binds the KEM ciphertext.
const BIND_PERSONAL: &[u8; 16] = b"ZCosignKemBind_3";
/// The personalization of the hash of a KEM key.
const KEM_KEY_PERSONAL: &[u8; 16] = b"ZCosignKemKey__3";

/// A KEM public key, as it is on a card. Every value of this type passed
/// [`KemPublicKey::from_bytes`].
#[derive(Clone)]
pub struct KemPublicKey {
    key: x_wing::EncapsulationKey,
    bytes: Box<[u8; KEM_PUBLIC_KEY_LEN]>,
}

/// Whether `t̂ || ρ` passes the encapsulation key check of FIPS 203, section
/// 7.2 (every 12-bit coefficient of `t̂` is below q, so that decoding and
/// encoding again gives the same bytes), and `t̂` is not all zero.
fn ml_kem_key_is_sound(pk_m: &[u8; ML_KEM_KEY_LEN]) -> bool {
    let t_hat = &pk_m[..T_HAT_LEN];
    let mut again = [0u8; T_HAT_LEN];
    let mut nonzero = false;
    let groups = t_hat.as_chunks::<3>().0.iter();
    for (&[b0, b1, b2], out) in groups.zip(again.as_chunks_mut::<3>().0) {
        let (b0, b1, b2) = (u16::from(b0), u16::from(b1), u16::from(b2));
        // ByteDecode_12, which reduces modulo q, then ByteEncode_12.
        let c0 = (b0 | (b1 & 0x0f) << 8) % Q;
        let c1 = (b1 >> 4 | b2 << 4) % Q;
        nonzero |= c0 != 0 || c1 != 0;
        out[0] = c0.to_le_bytes()[0];
        out[1] = (c0 >> 8 | (c1 & 0x0f) << 4).to_le_bytes()[0];
        out[2] = (c1 >> 4).to_le_bytes()[0];
    }
    again[..] == *t_hat && nonzero
}

/// Whether the X25519 half contributes: its shared secret with a fixed
/// secret is not all zero. That is false exactly for the points of small
/// order, in any of their encodings, among them the all-zero key.
fn x25519_key_is_sound(pk_x: &[u8; 32]) -> bool {
    let probe = x25519_dalek::StaticSecret::from([0x5a; 32]);
    probe
        .diffie_hellman(&x25519_dalek::PublicKey::from(*pk_x))
        .was_contributory()
}

impl KemPublicKey {
    /// From `pk_M || pk_X`. `None` for a wrong length; an ML-KEM half that
    /// fails the check of FIPS 203, section 7.2, or whose `t̂` is all zero; or
    /// an X25519 half of small order. A key with a degenerate half would be
    /// readable by whoever breaks the other half alone.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let bytes: Box<[u8; KEM_PUBLIC_KEY_LEN]> = Box::new(bytes.try_into().ok()?);
        let (pk_m, pk_x) = bytes.split_at(ML_KEM_KEY_LEN);
        if !ml_kem_key_is_sound(pk_m.try_into().ok()?)
            || !x25519_key_is_sound(pk_x.try_into().ok()?)
        {
            return None;
        }
        let key = x_wing::EncapsulationKey::new_from_slice(&bytes[..]).ok()?;
        Some(KemPublicKey { key, bytes })
    }

    /// `pk_M || pk_X`.
    pub fn as_bytes(&self) -> &[u8; KEM_PUBLIC_KEY_LEN] {
        &self.bytes
    }

    /// `H_"ZCosignKemKey__3"(pk_M || pk_X)`, which the card's signature and
    /// the key of every frame to this key cover.
    pub fn hash(&self) -> [u8; 32] {
        kem_key_hash(&self.bytes)
    }

    /// A fresh encapsulation from the operating system's randomness.
    fn encapsulate(
        &self,
    ) -> Result<([u8; KEM_CIPHERTEXT_LEN], Zeroizing<[u8; 32]>), OsRandomFailed> {
        let mut randomness = Zeroizing::new([0u8; x_wing::ENCAPSULATION_RANDOMNESS_SIZE]);
        fill_randomness(&mut randomness)?;
        Ok(self.encapsulate_with(&randomness))
    }

    /// The only call of `x_wing::EncapsulationKey::encapsulate_deterministic`.
    ///
    /// That function is public but `#[doc(hidden)]` in `x-wing` 0.1.1, with
    /// or without its `hazmat` feature: it is outside the crate's semver
    /// promise. Cargo.toml pins `x-wing` to exactly 0.1.1 for this reason,
    /// and `x_wing_draft_vectors` and `the_hidden_encapsulation_is_unchanged`
    /// fail if its behaviour changes. `randomness` must be 64 fresh uniform
    /// bytes, never reused.
    fn encapsulate_with(
        &self,
        randomness: &[u8; x_wing::ENCAPSULATION_RANDOMNESS_SIZE],
    ) -> ([u8; KEM_CIPHERTEXT_LEN], Zeroizing<[u8; 32]>) {
        let (ct, mut ss) = self.key.encapsulate_deterministic(randomness.into());
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&ss);
        ss[..].zeroize();
        (ct.into(), out)
    }
}

/// See [`KemPublicKey::hash`]. `key` has the length of a KEM key.
fn kem_key_hash(key: &[u8; KEM_PUBLIC_KEY_LEN]) -> [u8; 32] {
    hash(KEM_KEY_PERSONAL, &[key])
}

#[cfg(test)]
thread_local! {
    /// The randomness of the next encapsulation on this thread, for tests
    /// that check known answers through [`KemPublicKey::encapsulate`].
    static TEST_RANDOMNESS: std::cell::Cell<Option<[u8; 64]>> = const { std::cell::Cell::new(None) };
}

/// The randomness of an encapsulation: the operating system's, except where
/// a test set it.
fn fill_randomness(out: &mut [u8; 64]) -> Result<(), OsRandomFailed> {
    #[cfg(test)]
    if let Some(given) = TEST_RANDOMNESS.with(std::cell::Cell::take) {
        *out = given;
        return Ok(());
    }
    getrandom::fill(out).map_err(|_| OsRandomFailed)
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
    /// A fresh key from the operating system's randomness. A seed whose
    /// public key is degenerate (which no one is expected ever to draw) is
    /// drawn again.
    pub fn generate() -> Result<Self, OsRandomFailed> {
        loop {
            let mut seed = Zeroizing::new([0u8; KEM_SECRET_LEN]);
            getrandom::fill(seed.as_mut()).map_err(|_| OsRandomFailed)?;
            if let Some(key) = Self::from_bytes(&seed) {
                return Ok(key);
            }
        }
    }

    /// From the 32-byte seed. `None` if its public key fails
    /// [`KemPublicKey::from_bytes`].
    pub fn from_bytes(seed: &[u8; KEM_SECRET_LEN]) -> Option<Self> {
        let key = x_wing::DecapsulationKey::new(seed.into());
        let public =
            KemPublicKey::from_bytes(&x_wing::Decapsulator::encapsulation_key(&key).to_bytes())?;
        Some(KemSecretKey { key, public })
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
        let mut ss = self.key.decapsulate(ct.into());
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&ss);
        ss[..].zeroize();
        out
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
    /// The KEM key on the recipient's card is past its expiry.
    #[error("the encryption key on the card of {0} has expired; it needs a new identity")]
    KeyExpired(String),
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
    /// The authentication tag did not verify: changed on the way, encrypted
    /// to another key, for another cosigner or network.
    #[error("an encrypted frame did not decrypt: it was changed, or encrypted to another cosigner or key")]
    Decrypt,
    /// The frame inside is malformed, or its signed header names another
    /// network or recipient than the key was bound to.
    #[error("an encrypted frame holds a frame for another cosigner or network")]
    Mismatch,
}

/// What the key of a frame is bound to besides its ciphertext, as canonical
/// bytes: magic, version, network, the recipient's fingerprint and the hash
/// of its KEM key.
fn bound_bytes(
    version: u8,
    network: u8,
    recipient: &Fingerprint,
    kem_key_hash: &[u8; 32],
) -> [u8; BOUND_LEN] {
    let mut out = [0u8; BOUND_LEN];
    let mut at = 0;
    for part in [&MAGIC[..], &[version, network], &recipient.0, kem_key_hash] {
        out[at..at + part.len()].copy_from_slice(part);
        at += part.len();
    }
    debug_assert_eq!(at, BOUND_LEN);
    out
}

/// The bound fields as the signed header of a frame gives them.
fn bound_of_header(h: &Header, kem_key_hash: &[u8; 32]) -> [u8; BOUND_LEN] {
    bound_bytes(VERSION, h.network, &h.recipient, kem_key_hash)
}

/// HKDF-SHA-256 (RFC 5869) to 44 bytes, by hand, so that the PRK is wiped.
/// `hmac` and `sha2` are built with `zeroize`, so the HMAC states are too.
fn hkdf_sha256(salt: &[u8; 32], ikm: &[u8; 32], info: &[u8]) -> Zeroizing<[u8; 44]> {
    let mac = |key: &[u8], parts: &[&[u8]]| -> Zeroizing<[u8; 32]> {
        let mut m = <Hmac<Sha256>>::new_from_slice(key).expect("HMAC takes any key length");
        for part in parts {
            m.update(part);
        }
        let mut out = Zeroizing::new([0u8; 32]);
        // `CtOutput` wipes itself on drop; copy out of it by reference.
        out.copy_from_slice(m.finalize().as_bytes());
        out
    };
    let prk = mac(salt, &[ikm]);
    let t1 = mac(&prk[..], &[info, &[1]]);
    let t2 = mac(&prk[..], &[&t1[..], info, &[2]]);
    let mut okm = Zeroizing::new([0u8; 44]);
    okm[..32].copy_from_slice(&t1[..]);
    okm[32..].copy_from_slice(&t2[..12]);
    okm
}

/// The AEAD key and nonce, as `okm[..32]` and `okm[32..]`: HKDF-SHA-256 with
/// the X-Wing shared secret as the input key material, a salt that binds the
/// whole KEM ciphertext, and an info that binds the version, the network,
/// the recipient and its KEM key. `None` for a ciphertext or a key of the
/// wrong length, so that no two inputs of different shapes share a hash.
fn derive(
    ss: &[u8; 32],
    ct: &[u8],
    network: u8,
    recipient: &Fingerprint,
    recipient_key: &[u8],
) -> Option<Zeroizing<[u8; 44]>> {
    let ct: &[u8; KEM_CIPHERTEXT_LEN] = ct.try_into().ok()?;
    let recipient_key: &[u8; KEM_PUBLIC_KEY_LEN] = recipient_key.try_into().ok()?;
    let salt = hash(BIND_PERSONAL, &[ct]);
    let bound = bound_bytes(VERSION, network, recipient, &kem_key_hash(recipient_key));
    let mut info = [0u8; KEY_LABEL.len() + BOUND_LEN];
    info[..KEY_LABEL.len()].copy_from_slice(KEY_LABEL);
    info[KEY_LABEL.len()..].copy_from_slice(&bound);
    Some(hkdf_sha256(&salt, ss, &info))
}

/// The AEAD instance and nonce of `okm`. The instance wipes its key on drop
/// (`chacha20poly1305` is built with `zeroize`).
fn aead_of(okm: &[u8; 44]) -> (ChaCha20Poly1305, [u8; 12]) {
    let key = ChaCha20Poly1305::new_from_slice(&okm[..32]).expect("32 bytes");
    let nonce: [u8; 12] = okm[32..].try_into().expect("12 bytes");
    (key, nonce)
}

/// Encrypts a signed frame to its recipient, whose card is `to`.
pub fn encrypt(to: &Card, frame: &[u8]) -> Result<Vec<u8>, EncryptError> {
    encrypt_at(to, frame, now())
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// [`encrypt`], at the Unix time `now`.
pub(crate) fn encrypt_at(to: &Card, frame: &[u8], now: u64) -> Result<Vec<u8>, EncryptError> {
    let parsed = Frame::parse(frame).ok_or(EncryptError::NotAFrame)?;
    if parsed.header.recipient != to.fingerprint() {
        return Err(EncryptError::WrongCard);
    }
    if now > to.kem_not_after() {
        return Err(EncryptError::KeyExpired(to.name().to_owned()));
    }
    let (ct, ss) = to.kem_key().encapsulate()?;
    Ok(seal(
        &ss,
        &ct,
        parsed.header.network,
        &parsed.header.recipient,
        to.kem_key(),
        frame,
    ))
}

/// `magic || version || ct || ChaCha20-Poly1305(frame)`, under the key that
/// `ss`, `ct`, the network, the recipient and its KEM key give.
fn seal(
    ss: &[u8; 32],
    ct: &[u8; KEM_CIPHERTEXT_LEN],
    network: u8,
    recipient: &Fingerprint,
    recipient_key: &KemPublicKey,
    frame: &[u8],
) -> Vec<u8> {
    let okm = derive(ss, ct, network, recipient, recipient_key.as_bytes())
        .expect("fixed-length ciphertext and key");
    let (aead, nonce) = aead_of(&okm);
    let mut aad = Vec::with_capacity(PREFIX_LEN + KEM_CIPHERTEXT_LEN);
    aad.extend_from_slice(&MAGIC);
    aad.push(VERSION);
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

/// Decrypts a frame that arrived for `me` on `network`, and returns the
/// signed frame inside. Its signature is not checked here: the session does
/// that, and it takes the wallet, policy, sender, sequence number and chunk
/// from the signed header alone.
pub fn decrypt(me: &Identity, network: Network, bytes: &[u8]) -> Result<Vec<u8>, DecryptError> {
    if let Some(rest) = bytes.strip_prefix(&PLAIN_MAGIC) {
        // Versions 1 and 2 sent signed frames without this layer.
        return Err(match rest.first() {
            Some(&v @ (1 | 2)) => DecryptError::OldVersion(v),
            _ => DecryptError::Malformed,
        });
    }
    let rest = bytes.strip_prefix(&MAGIC).ok_or(DecryptError::Malformed)?;
    if rest.first() != Some(&VERSION) {
        // No version but this one ever used this magic.
        return Err(DecryptError::Malformed);
    }
    if bytes.len() <= OVERHEAD || bytes.len() > crate::frame::MAX_SEALED {
        return Err(DecryptError::Malformed);
    }
    let (aad, sealed) = bytes.split_at(PREFIX_LEN + KEM_CIPHERTEXT_LEN);
    let ct: &[u8; KEM_CIPHERTEXT_LEN] = aad[PREFIX_LEN..].try_into().expect("split there");
    let fingerprint = me.card().fingerprint();
    let key = me.kem().public_key();
    let ss = me.kem().decapsulate(ct);
    let okm = derive(&ss, ct, network.to_byte(), &fingerprint, key.as_bytes())
        .ok_or(DecryptError::Malformed)?;
    let (aead, nonce) = aead_of(&okm);
    let frame = aead
        .decrypt((&nonce).into(), Payload { msg: sealed, aad })
        .map_err(|_| DecryptError::Decrypt)?;
    // The signed header inside must name exactly what the key was bound to.
    let inner = Frame::parse(&frame).ok_or(DecryptError::Mismatch)?;
    let mine = bound_bytes(VERSION, network.to_byte(), &fingerprint, &key.hash());
    if bound_of_header(&inner.header, &key.hash()) != mine {
        return Err(DecryptError::Mismatch);
    }
    Ok(frame)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{seal as sign, Envelope};
    use crate::message::Kind;
    use crate::session::{PolicyId, SessionId};
    use ml_kem::{EncapsulationKey, MlKem768};

    const NET: Network = Network::Regtest;
    /// Its byte on the wire: Testnet and regtest share it (ZIP 48).
    const NB: u8 = 1;

    /// A signed frame from `from` to `to`.
    fn frame_on(from: &Identity, to: &Identity, seq: u64, network: Network) -> Vec<u8> {
        let envelope = Envelope {
            kind: Kind::KeyBatch,
            network,
            session: SessionId([5; 32]),
            policy: PolicyId::NONE,
            recipient: to.card().fingerprint(),
            seq,
            created: 0,
        };
        sign(from, &envelope, b"a key batch").unwrap().remove(0)
    }

    fn frame(from: &Identity, to: &Identity, seq: u64) -> Vec<u8> {
        frame_on(from, to, seq, NET)
    }

    fn three() -> [Identity; 3] {
        ["Alice", "Bob", "Carol"].map(|n| Identity::generate(n).unwrap())
    }

    fn hex_of(v: &serde_json::Value, k: &str) -> Vec<u8> {
        hex::decode(v[k].as_str().unwrap()).unwrap()
    }

    #[test]
    fn a_frame_decrypts_for_its_recipient_only() {
        let [alice, bob, carol] = three();
        let plain = frame(&alice, &bob, 1);
        let sealed = encrypt(bob.card(), &plain).unwrap();
        assert_eq!(sealed.len(), plain.len() + OVERHEAD);
        // SPEC.md, sections 5 and 5.1.
        assert_eq!((OVERHEAD, crate::frame::CHUNK_LEN), (1141, 257_395));
        assert_eq!(decrypt(&bob, NET, &sealed), Ok(plain.clone()));
        assert_eq!(decrypt(&carol, NET, &sealed), Err(DecryptError::Decrypt));
        // Testnet and regtest share a network byte (ZIP 48).
        assert_eq!(decrypt(&bob, Network::Test, &sealed), Ok(plain.clone()));
        // Every encryption is a fresh encapsulation.
        let again = encrypt(bob.card(), &plain).unwrap();
        assert_ne!(again[PREFIX_LEN..], sealed[PREFIX_LEN..]);
        // A card is used only for the frame's own recipient.
        assert_eq!(encrypt(carol.card(), &plain), Err(EncryptError::WrongCard));
        assert_eq!(encrypt(bob.card(), b"ZCSG"), Err(EncryptError::NotAFrame));
    }

    /// Nothing about the wallet, the policy, the sender, the recipient, the
    /// sequence number or the chunk is in clear: only the magic, the version
    /// and the KEM ciphertext, which is fresh randomness.
    #[test]
    fn no_cosign_metadata_travels_in_clear() {
        let [alice, bob, _] = three();
        let plain = frame(&alice, &bob, 0x0102_0304_0506_0708);
        let h = Frame::parse(&plain).unwrap().header;
        let sealed = encrypt(bob.card(), &plain).unwrap();
        assert_eq!(&sealed[..PREFIX_LEN], b"ZCSE\x03");
        let fields: [&[u8]; 6] = [
            &h.session.0,
            &h.sender.0,
            &h.recipient.0,
            &bob.kem().public_key().hash(),
            &h.seq.to_le_bytes(),
            &h.payload_hash,
        ];
        for field in fields {
            for part in field.chunks(8) {
                assert!(!sealed.windows(part.len()).any(|w| w == part));
            }
        }
        // The signed frame from seq 1 and from seq 2 encrypt to prefixes that
        // differ only in the fresh ciphertext.
        let other = encrypt(bob.card(), &frame(&alice, &bob, 2)).unwrap();
        assert_eq!(sealed[..PREFIX_LEN], other[..PREFIX_LEN]);
    }

    /// A changed bit anywhere fails: the prefix, either half of the KEM
    /// ciphertext, the encrypted frame and the tag.
    #[test]
    fn tampering_with_either_half_of_the_ciphertext_fails() {
        let [alice, bob, _] = three();
        let sealed = encrypt(bob.card(), &frame(&alice, &bob, 1)).unwrap();
        let ct_m = PREFIX_LEN..PREFIX_LEN + 1088;
        let ct_x = PREFIX_LEN + 1088..PREFIX_LEN + KEM_CIPHERTEXT_LEN;
        let mut checked = 0;
        for i in (0..sealed.len()).filter(|i| *i < PREFIX_LEN + KEM_CIPHERTEXT_LEN || i % 7 == 0) {
            let mut bad = sealed.clone();
            bad[i] ^= 0x40;
            let got = decrypt(&bob, NET, &bad);
            assert!(got.is_err(), "byte {i}");
            if i >= PREFIX_LEN {
                assert_eq!(got, Err(DecryptError::Decrypt), "byte {i}");
            }
            checked += 1;
        }
        assert!(checked > PREFIX_LEN + KEM_CIPHERTEXT_LEN);
        // The halves swapped for those of another encapsulation to the same key.
        let other = encrypt(bob.card(), &frame(&alice, &bob, 1)).unwrap();
        for half in [ct_m, ct_x] {
            let mut bad = sealed.clone();
            bad[half.clone()].copy_from_slice(&other[half]);
            assert_eq!(decrypt(&bob, NET, &bad), Err(DecryptError::Decrypt));
        }
        // Shortened or lengthened.
        assert!(decrypt(&bob, NET, &sealed[..sealed.len() - 1]).is_err());
        assert!(decrypt(&bob, NET, &[&sealed[..], &[0]].concat()).is_err());
        assert_eq!(
            decrypt(&bob, NET, &sealed[..OVERHEAD]),
            Err(DecryptError::Malformed)
        );
    }

    /// A recipient that decrypted a frame cannot re-address it: encrypted to
    /// another cosigner, the signed header inside still names the first one.
    /// Nor can it move a frame to another network.
    #[test]
    fn a_ciphertext_cannot_be_redirected_to_another_recipient() {
        let [alice, bob, carol] = three();
        let to_bob = frame(&alice, &bob, 1);
        let sealed = encrypt(bob.card(), &to_bob).unwrap();
        // Carol's key does not decapsulate Bob's ciphertext, and the key is
        // bound to Bob's fingerprint and KEM key.
        assert_eq!(decrypt(&carol, NET, &sealed), Err(DecryptError::Decrypt));
        // Bob encrypts the frame he got to Carol, bound to Carol.
        let (ct, ss) = carol.card().kem_key().encapsulate().unwrap();
        let forged = seal(
            &ss,
            &ct,
            NB,
            &carol.card().fingerprint(),
            carol.card().kem_key(),
            &to_bob,
        );
        assert_eq!(decrypt(&carol, NET, &forged), Err(DecryptError::Mismatch));
        // A frame encrypted under another network byte (0, Mainnet).
        let (ct, ss) = bob.card().kem_key().encapsulate().unwrap();
        let forged = seal(
            &ss,
            &ct,
            0,
            &bob.card().fingerprint(),
            bob.card().kem_key(),
            &to_bob,
        );
        assert_eq!(decrypt(&bob, NET, &forged), Err(DecryptError::Decrypt));
        // Something that is not a frame of this version at all.
        let (ct, ss) = bob.card().kem_key().encapsulate().unwrap();
        let junk = seal(
            &ss,
            &ct,
            NB,
            &bob.card().fingerprint(),
            bob.card().kem_key(),
            b"not a frame",
        );
        assert_eq!(decrypt(&bob, NET, &junk), Err(DecryptError::Mismatch));
    }

    /// The check after decryption compares canonical bytes, so every bound
    /// field takes part.
    #[test]
    fn the_inner_check_compares_canonical_bytes() {
        let [alice, bob, carol] = three();
        let h = Frame::parse(&frame(&alice, &bob, 1)).unwrap().header;
        let kh = bob.kem().public_key().hash();
        let mine = bound_bytes(VERSION, NB, &bob.card().fingerprint(), &kh);
        assert_eq!(bound_of_header(&h, &kh), mine);
        assert_ne!(bound_of_header(&h, &carol.kem().public_key().hash()), mine);
        let mut other = h.clone();
        other.network = 0;
        assert_ne!(bound_of_header(&other, &kh), mine);
        let mut other = h.clone();
        other.recipient = carol.card().fingerprint();
        assert_ne!(bound_of_header(&other, &kh), mine);
        assert_ne!(bound_bytes(2, NB, &bob.card().fingerprint(), &kh), mine);
    }

    /// `derive` refuses inputs of the wrong length, so that the hashes it
    /// computes never see two shapes of input.
    #[test]
    fn derive_rejects_inputs_of_the_wrong_length() {
        let sk = KemSecretKey::generate().unwrap();
        let pk = sk.public_key().as_bytes();
        let fp = Fingerprint([1; 32]);
        let ct = [7u8; KEM_CIPHERTEXT_LEN];
        assert!(derive(&[0; 32], &ct, NB, &fp, pk).is_some());
        // The network byte is bound.
        assert_ne!(
            derive(&[0; 32], &ct, 0, &fp, pk).unwrap()[..],
            derive(&[0; 32], &ct, NB, &fp, pk).unwrap()[..]
        );
        for n in [0, KEM_CIPHERTEXT_LEN - 1, KEM_CIPHERTEXT_LEN + 1] {
            assert!(derive(&[0; 32], &vec![7; n], NB, &fp, pk).is_none(), "{n}");
        }
        for n in [0, KEM_PUBLIC_KEY_LEN - 1, KEM_PUBLIC_KEY_LEN + 1] {
            assert!(derive(&[0; 32], &ct, NB, &fp, &vec![1; n]).is_none(), "{n}");
        }
    }

    /// There is one mode, and it needs both halves. A ciphertext with only
    /// the classical or only the post-quantum part, or a derivation from one
    /// shared secret alone, is rejected; so are messages of wire version 2,
    /// which had neither.
    #[test]
    fn a_classical_only_or_post_quantum_only_downgrade_is_impossible() {
        use sha3::{Digest, Sha3_256};
        let [alice, bob, _] = three();
        let plain = frame(&alice, &bob, 1);
        let sealed = encrypt(bob.card(), &plain).unwrap();
        let (prefix, rest) = sealed.split_at(PREFIX_LEN);
        let (ct, body) = rest.split_at(KEM_CIPHERTEXT_LEN);
        // A ciphertext with one half only.
        for half in [&ct[..1088], &ct[1088..]] {
            let short = [prefix, half, body].concat();
            assert!(decrypt(&bob, NET, &short).is_err());
        }
        // A key with one half only is no card key (degenerate halves are
        // rejected too: see `degenerate_kem_keys_are_rejected`).
        let pk = bob.kem().public_key().as_bytes();
        assert!(KemPublicKey::from_bytes(&pk[..1184]).is_none());
        assert!(KemPublicKey::from_bytes(&pk[1184..]).is_none());
        // A sender that derives the key from one shared secret alone, as a
        // downgraded implementation would, is not understood.
        let eseed = [3u8; 64];
        let (ct, _) = bob.kem().public_key().encapsulate_with(&eseed);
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
        let fp = bob.card().fingerprint();
        let key = bob.kem().public_key();
        for ss in [
            one_half(&[0; 32], ss_x.as_bytes()),
            one_half(&ss_m, &[0; 32]),
            *ss_x.as_bytes(),
            <[u8; 32]>::try_from(&ss_m[..]).unwrap(),
        ] {
            let forged = seal(&ss, &ct, NB, &fp, key, &plain);
            assert_eq!(decrypt(&bob, NET, &forged), Err(DecryptError::Decrypt));
        }
        let both = one_half(&ss_m, ss_x.as_bytes());
        let honest = seal(&both, &ct, NB, &fp, key, &plain);
        assert_eq!(decrypt(&bob, NET, &honest), Ok(plain.clone()));
        // SPEC.md 5.1, step 1. Versions 1 and 2 sent the signed frame itself
        // ("ZCSG"), and are named. No other version of "ZCSG" or "ZCSE" exists:
        // those are malformed.
        for v in [1, 2] {
            let mut old = plain.clone();
            old[4] = v;
            assert_eq!(decrypt(&bob, NET, &old), Err(DecryptError::OldVersion(v)));
        }
        for v in [0, 4, 255] {
            let mut other = plain.clone();
            other[4] = v;
            assert_eq!(decrypt(&bob, NET, &other), Err(DecryptError::Malformed));
        }
        for v in [0, 1, 2, 4, 255] {
            let mut other = sealed.clone();
            other[4] = v;
            assert_eq!(decrypt(&bob, NET, &other), Err(DecryptError::Malformed));
        }
        assert!(DecryptError::OldVersion(2)
            .to_string()
            .contains("wire version 2"));
        // A signed frame of this version without the encryption is refused too.
        assert_eq!(decrypt(&bob, NET, &plain), Err(DecryptError::Malformed));
    }

    /// The X25519 encodings of points of small order: 0, 1, the two points
    /// of order 8, p - 1, p and p + 1 (libsodium's list), and each with the
    /// top bit set, which X25519 ignores.
    const SMALL_ORDER: [&str; 14] = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "0100000000000000000000000000000000000000000000000000000000000080",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    ];

    /// A KEM key with a degenerate half is no KEM key: an X25519 half of
    /// small order (all zero among them), an ML-KEM `t̂` that is all zero, or
    /// a coefficient of `t̂` that is not below q.
    #[test]
    fn degenerate_kem_keys_are_rejected() {
        let sk = KemSecretKey::generate().unwrap();
        let good = *sk.public_key().as_bytes();
        assert!(KemPublicKey::from_bytes(&good).is_some());
        // X25519 half all zero, and every other small-order encoding.
        for point in SMALL_ORDER {
            let mut bad = good;
            bad[ML_KEM_KEY_LEN..].copy_from_slice(&hex::decode(point).unwrap());
            assert!(KemPublicKey::from_bytes(&bad).is_none(), "{point}");
        }
        // `x-wing` itself accepts those: the check is Cosign's.
        let mut zero_x = good;
        zero_x[ML_KEM_KEY_LEN..].fill(0);
        assert!(x_wing::EncapsulationKey::new_from_slice(&zero_x).is_ok());
        // ML-KEM `t̂` all zero, `ρ` kept: x-wing accepts it, Cosign does not.
        let mut zero_t = good;
        zero_t[..T_HAT_LEN].fill(0);
        assert!(x_wing::EncapsulationKey::new_from_slice(&zero_t).is_ok());
        assert!(KemPublicKey::from_bytes(&zero_t).is_none());
        // One coefficient out of range, in either position of a 3-byte group:
        // q itself, and the largest 12-bit value.
        for (at, bytes) in [
            (0, [0x01, 0x0d]), // c0 = 0xd01 = 3329
            (0, [0xff, 0x0f]), // c0 = 4095
            (1, [0x10, 0xd0]), // c1 = 0xd01 = 3329
            (1, [0xf0, 0xff]), // c1 = 4095
        ] {
            let mut bad = good;
            let group = 3 * 100;
            if at == 0 {
                bad[group] = bytes[0];
                bad[group + 1] = (bad[group + 1] & 0xf0) | bytes[1];
            } else {
                bad[group + 1] = (bad[group + 1] & 0x0f) | bytes[0];
                bad[group + 2] = bytes[1];
            }
            assert!(!ml_kem_key_is_sound(
                bad[..ML_KEM_KEY_LEN].try_into().unwrap()
            ));
            assert!(KemPublicKey::from_bytes(&bad).is_none(), "{at} {bytes:?}");
        }
        // The largest coefficient in range is fine.
        let mut edge = good;
        edge[0] = 0x00;
        edge[1] = (edge[1] & 0xf0) | 0x0d; // c0 = 3328
        assert!(ml_kem_key_is_sound(
            edge[..ML_KEM_KEY_LEN].try_into().unwrap()
        ));
    }

    /// The test vectors of draft-connolly-cfrg-xwing-kem: key generation from
    /// a seed, encapsulation from given randomness through
    /// [`KemPublicKey::encapsulate`] itself (the function that [`encrypt`]
    /// calls), and decapsulation.
    #[test]
    fn x_wing_draft_vectors() {
        let json: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/xwing-draft.json")).unwrap();
        let cases = json["vectors"].as_array().unwrap();
        assert_eq!(cases.len(), 3);
        for case in cases {
            let seed: [u8; 32] = hex_of(case, "seed").try_into().unwrap();
            assert_eq!(hex_of(case, "sk"), seed);
            let sk = KemSecretKey::from_bytes(&seed).unwrap();
            assert_eq!(&sk.public_key().as_bytes()[..], hex_of(case, "pk"));
            let pk = KemPublicKey::from_bytes(&hex_of(case, "pk")).unwrap();
            let eseed: [u8; 64] = hex_of(case, "eseed").try_into().unwrap();
            TEST_RANDOMNESS.with(|r| r.set(Some(eseed)));
            let (ct, ss) = pk.encapsulate().unwrap();
            assert_eq!(TEST_RANDOMNESS.with(std::cell::Cell::take), None);
            assert_eq!(&ct[..], hex_of(case, "ct"));
            assert_eq!(&ss[..], hex_of(case, "ss"));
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

    /// `encapsulate_deterministic` is a hidden API of `x-wing`; if a release
    /// changes how it uses its randomness, this fails. The answer is
    /// recomputed from the parts: ML-KEM-768 with the first 32 bytes, X25519
    /// with the last 32, and X-Wing's combiner.
    #[test]
    fn the_hidden_encapsulation_is_unchanged() {
        use sha3::{Digest, Sha3_256};
        let sk = KemSecretKey::from_bytes(&[0x11; 32]).unwrap();
        let pk = sk.public_key().as_bytes();
        let mut eseed = [0u8; 64];
        for (i, b) in eseed.iter_mut().enumerate() {
            *b = u8::try_from(i).unwrap();
        }
        let (ct, ss) = sk.public_key().encapsulate_with(&eseed);
        let ek_m = EncapsulationKey::<MlKem768>::new_from_slice(&pk[..1184]).unwrap();
        let (ct_m, ss_m) = ek_m.encapsulate_deterministic(&eseed[..32].try_into().unwrap());
        let esk = x25519_dalek::StaticSecret::from(<[u8; 32]>::try_from(&eseed[32..]).unwrap());
        let ct_x = x25519_dalek::PublicKey::from(&esk);
        let ss_x = esk.diffie_hellman(&x25519_dalek::PublicKey::from(
            <[u8; 32]>::try_from(&pk[1184..]).unwrap(),
        ));
        assert_eq!(&ct[..1088], &ct_m[..]);
        assert_eq!(&ct[1088..], ct_x.as_bytes());
        let mut h = Sha3_256::new();
        for part in [
            &ss_m[..],
            ss_x.as_bytes(),
            ct_x.as_bytes(),
            &pk[1184..],
            br"\.//^\",
        ] {
            h.update(part);
        }
        assert_eq!(ss[..], h.finalize()[..]);
        // And it is deterministic in its randomness, and only in it.
        assert_eq!(sk.public_key().encapsulate_with(&eseed).0, ct);
        eseed[63] ^= 1;
        assert_ne!(sk.public_key().encapsulate_with(&eseed).0, ct);
    }

    /// The hand-written HKDF is RFC 5869's, checked against the `hkdf` crate.
    #[test]
    fn hkdf_by_hand_matches_rfc_5869() {
        let (salt, ikm) = ([0x0b; 32], [0x42; 32]);
        let info = b"some info";
        let mut expected = [0u8; 44];
        hkdf::Hkdf::<Sha256>::new(Some(&salt), &ikm)
            .expand(info, &mut expected)
            .unwrap();
        assert_eq!(*hkdf_sha256(&salt, &ikm, info), expected);
    }

    /// A known answer for the layer of SPEC.md section 5.1 above X-Wing:
    /// salt, info, HKDF, and ChaCha20-Poly1305 with its associated data. The
    /// expected bytes were computed from the SPEC by a separate program
    /// (Python's `hashlib`, `hmac` and `cryptography`), not by this code.
    #[test]
    fn the_frame_key_layer_matches_its_known_answer() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/cosign-frame-key.json")).unwrap();
        let ss: [u8; 32] = hex_of(&v, "ss").try_into().unwrap();
        let ct: [u8; KEM_CIPHERTEXT_LEN] = hex_of(&v, "ct").try_into().unwrap();
        let pk = KemPublicKey::from_bytes(&hex_of(&v, "kem_key")).unwrap();
        let fp = Fingerprint(hex_of(&v, "recipient").try_into().unwrap());
        let network = u8::try_from(v["network"].as_u64().unwrap()).unwrap();
        assert_eq!(pk.hash()[..], hex_of(&v, "kem_key_hash"));
        assert_eq!(hash(BIND_PERSONAL, &[&ct])[..], hex_of(&v, "salt"));
        let okm = derive(&ss, &ct, network, &fp, pk.as_bytes()).unwrap();
        assert_eq!(okm[..], hex_of(&v, "okm"));
        let plaintext = hex_of(&v, "plaintext");
        let sealed = seal(&ss, &ct, network, &fp, &pk, &plaintext);
        assert_eq!(sealed, hex_of(&v, "sealed"));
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
        let (ct, ss) = sk.public_key().encapsulate_with(&eseed);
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
