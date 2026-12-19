//! A cosigner's long-term identity, the card it gives to the others, and the
//! fingerprint they compare. SPEC.md section 3.
//!
//! The fingerprint is the hash of the identity's signing key, and nothing
//! else. Everything else on a card is in one statement that the signing key
//! signs: the name (a display label), the transport address (opaque bytes;
//! for Zunker Post, a Testnet Unified Address) and the KEM key for encryption
//! ([`crate::encryption`]), with its epoch and expiry.
//!
//! People compare a fingerprint once, out of band. It has to stay the same
//! when the KEM key or the transport address changes, which forward secrecy
//! will make routine; the epoch and the expiry in the signed statement are
//! what that rotation will build on.

use std::fmt;

use orchard::keys::{FullViewingKey, Scope, SpendingKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;
use zunker_client::orchard_receiver;

use crate::composite::{OsRandomFailed, SigningKey, VerifyingKey};
use crate::encryption::{KemPublicKey, KemSecretKey, KEM_SECRET_LEN};
use crate::wire::{hash, id32};

const CARD_FORMAT: &str = "zunker-cosign-card-3";
const IDENTITY_FORMAT: &str = "zunker-cosign-identity-3";
/// Earlier formats: of wire version 2 (no KEM key), and of wire version 3
/// before the fingerprint covered the signing key alone.
const OLD_CARD_FORMATS: [&str; 2] = ["zunker-cosign-card-1", "zunker-cosign-card-2"];
const OLD_IDENTITY_FORMATS: [&str; 2] = ["zunker-cosign-identity-1", "zunker-cosign-identity-2"];
/// The signature context of a card statement.
const CARD_CONTEXT: &[u8] = b"zunker-cosign/v3/card";
/// The longest transport address, in bytes.
pub const MAX_TRANSPORT_ADDRESS: usize = 1024;

id32! {
    /// The hash of a card's signing key. Cosigners compare it out of band, once.
    Fingerprint
}

impl Fingerprint {
    /// Eight groups of eight hex characters, for reading aloud.
    pub fn grouped(&self) -> String {
        let hex = self.to_string();
        let groups: Vec<&str> = (0..8).map(|i| &hex[i * 8..(i + 1) * 8]).collect();
        groups.join("-")
    }
}

/// Why a name, card or identity file was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdentityError {
    /// The name is not acceptable.
    #[error("a name is 1 to 32 letters, digits, spaces, '.', '_' or '-', starts with a letter or digit, and does not end with a space")]
    Name,
    /// Not a file of the expected format.
    #[error("not a {0} file: {1}")]
    Format(&'static str, String),
    /// The signing key on the card is invalid.
    #[error("the card has an invalid signing key")]
    Key,
    /// The KEM key on the card is missing or invalid.
    #[error("the card has an invalid KEM key")]
    KemKey,
    /// The card statement is not signed by the card's signing key.
    #[error("the card's name, transport address or KEM key is not signed by the card's identity")]
    KemKeyNotSigned,
    /// The KEM key's epoch is not 0, the only epoch of this version.
    #[error("the card's KEM key has epoch {0}; this version of Cosign knows only epoch 0")]
    KemEpoch(u32),
    /// A card or identity file of an earlier format.
    #[error("this {0} was made by an earlier version of Cosign, whose cards this version does not read; create a new identity and card with this version")]
    OldVersion(&'static str),
    /// The transport address on the card is empty, too long, or not a Testnet
    /// Unified Address with an Orchard receiver (what Zunker Post needs).
    #[error("the card has an unusable transport address: {0}")]
    Mailbox(String),
    /// Randomness failed.
    #[error(transparent)]
    Random(#[from] OsRandomFailed),
}

/// Whether `name` can name a cosigner or a wallet. The characters are those
/// that cannot change how a terminal shows a line, nor leave a directory.
pub fn valid_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && !name.ends_with(' ')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || " ._-".contains(c))
}

/// How long a new KEM key may be encrypted to: two years.
pub const KEM_KEY_LIFETIME: u64 = 2 * 365 * 24 * 60 * 60;

/// The public half of an identity.
#[derive(Clone)]
pub struct Card {
    name: String,
    key: VerifyingKey,
    /// The transport address. The protocol treats it as opaque bytes; Zunker
    /// Post needs a Testnet Unified Address, so this implementation holds a
    /// string.
    mailbox: String,
    kem: KemTerms,
    signature: Vec<u8>,
}

/// The KEM key of a card and what its signature says about it.
#[derive(Clone, Debug)]
struct KemTerms {
    key: KemPublicKey,
    /// Counts the KEM keys of the identity. This version has only epoch 0.
    epoch: u32,
    /// The last Unix time at which frames may be encrypted to the key.
    not_after: u64,
}

/// Only the format is read first, so that a file of an earlier version gets
/// a clear error.
#[derive(Deserialize)]
struct FormatOnly {
    format: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CardFile {
    format: String,
    name: String,
    signing_key: String,
    /// Hex of the transport address's bytes.
    transport_address: String,
    kem_key: String,
    kem_epoch: u32,
    kem_not_after: u64,
    signature: String,
}

/// What a card's signature covers: the fingerprint, which names the
/// identity; the name; the transport address; and the hash of the KEM key,
/// its epoch and its expiry.
///
/// ```text
/// fingerprint || len(name)[1] || name || len(transport_address)[2] || transport_address
///   || kem_key_hash[32] || kem_epoch[4] || kem_not_after[8]
/// ```
fn card_statement(
    fingerprint: &Fingerprint,
    name: &str,
    transport_address: &[u8],
    kem: &KemTerms,
) -> Vec<u8> {
    let name_len = u8::try_from(name.len()).expect("checked by valid_name");
    let address_len = u16::try_from(transport_address.len()).expect("checked: at most 1024");
    [
        &fingerprint.0[..],
        &[name_len],
        name.as_bytes(),
        &address_len.to_le_bytes(),
        transport_address,
        &kem.key.hash(),
        &kem.epoch.to_le_bytes(),
        &kem.not_after.to_le_bytes(),
    ]
    .concat()
}

/// Whether `mailbox` can be a transport address: 1 to
/// [`MAX_TRANSPORT_ADDRESS`] bytes, and (for Zunker Post) a Testnet Unified
/// Address with an Orchard receiver.
fn check_mailbox(mailbox: &str) -> Result<(), IdentityError> {
    if !(1..=MAX_TRANSPORT_ADDRESS).contains(&mailbox.len()) {
        return Err(IdentityError::Mailbox(format!(
            "it has {} bytes; it must have 1 to {MAX_TRANSPORT_ADDRESS}",
            mailbox.len()
        )));
    }
    orchard_receiver(mailbox).map_err(|e| IdentityError::Mailbox(e.to_string()))?;
    Ok(())
}

impl Card {
    fn new(
        name: String,
        key: VerifyingKey,
        mailbox: String,
        kem: KemTerms,
        signature: Vec<u8>,
    ) -> Result<Self, IdentityError> {
        if !valid_name(&name) {
            return Err(IdentityError::Name);
        }
        check_mailbox(&mailbox)?;
        if kem.epoch != 0 {
            return Err(IdentityError::KemEpoch(kem.epoch));
        }
        let card = Card {
            name,
            key,
            mailbox,
            kem,
            signature,
        };
        if !card
            .key
            .verify(CARD_CONTEXT, &card.statement(), &card.signature)
        {
            return Err(IdentityError::KemKeyNotSigned);
        }
        Ok(card)
    }

    /// What the card's signature covers.
    fn statement(&self) -> Vec<u8> {
        card_statement(
            &self.fingerprint(),
            &self.name,
            self.mailbox.as_bytes(),
            &self.kem,
        )
    }

    /// The name the cosigner chose: a display label, which the card's
    /// signature covers.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The key that signs its messages.
    pub fn key(&self) -> &VerifyingKey {
        &self.key
    }

    /// The transport address: for Zunker Post, the address whose Contact
    /// Mailbox receives its messages. The card's signature covers it.
    pub fn mailbox(&self) -> &str {
        &self.mailbox
    }

    /// The transport address as the opaque bytes that the protocol signs.
    pub fn transport_address(&self) -> &[u8] {
        self.mailbox.as_bytes()
    }

    /// The key that frames to this cosigner are encrypted to. Its signature
    /// by [`Card::key`] was checked when the card was read.
    pub fn kem_key(&self) -> &KemPublicKey {
        &self.kem.key
    }

    /// The epoch of the KEM key, which its signature covers.
    pub fn kem_epoch(&self) -> u32 {
        self.kem.epoch
    }

    /// The last Unix time at which frames may be encrypted to the KEM key.
    /// Its signature covers it.
    pub fn kem_not_after(&self) -> u64 {
        self.kem.not_after
    }

    /// BLAKE2b-256 of the signing key alone.
    pub fn fingerprint(&self) -> Fingerprint {
        fingerprint_of(&self.key)
    }

    /// Reads a card file. The result is untrusted until its fingerprint was compared.
    pub fn from_json(text: &str) -> Result<Self, IdentityError> {
        let bad = |e: String| IdentityError::Format(CARD_FORMAT, e);
        let format: FormatOnly = serde_json::from_str(text).map_err(|e| bad(e.to_string()))?;
        match format.format.as_str() {
            CARD_FORMAT => {}
            old if OLD_CARD_FORMATS.contains(&old) => {
                return Err(IdentityError::OldVersion("card"))
            }
            _ => return Err(bad(format.format)),
        }
        let file: CardFile = serde_json::from_str(text).map_err(|e| bad(e.to_string()))?;
        let key = hex::decode(&file.signing_key)
            .ok()
            .and_then(|b| VerifyingKey::from_bytes(&b))
            .ok_or(IdentityError::Key)?;
        let kem_key = hex::decode(&file.kem_key)
            .ok()
            .and_then(|b| KemPublicKey::from_bytes(&b))
            .ok_or(IdentityError::KemKey)?;
        let signature = hex::decode(&file.signature).map_err(|_| IdentityError::KemKeyNotSigned)?;
        let mailbox = hex::decode(&file.transport_address)
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .ok_or_else(|| IdentityError::Mailbox("not hexadecimal UTF-8".into()))?;
        let kem = KemTerms {
            key: kem_key,
            epoch: file.kem_epoch,
            not_after: file.kem_not_after,
        };
        Card::new(file.name, key, mailbox, kem, signature)
    }

    /// The card file. It does not contain the fingerprint: that has to come from
    /// the cosigner over another channel.
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(&CardFile {
            format: CARD_FORMAT.into(),
            name: self.name.clone(),
            signing_key: hex::encode(self.key.as_bytes()),
            transport_address: hex::encode(self.mailbox.as_bytes()),
            kem_key: hex::encode(self.kem.key.as_bytes()),
            kem_epoch: self.kem.epoch,
            kem_not_after: self.kem.not_after,
            signature: hex::encode(&self.signature),
        })
        .expect("strings serialize")
    }
}

/// The fingerprint of a signing key.
fn fingerprint_of(key: &VerifyingKey) -> Fingerprint {
    Fingerprint(hash(b"ZCosignIdentity3", &[key.as_bytes()]))
}

impl fmt::Debug for Card {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Card({:?}, {})", self.name, self.fingerprint())
    }
}

impl Serialize for Card {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_json())
    }
}

impl<'de> Deserialize<'de> for Card {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Card::from_json(&String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

/// A cosigner's secret identity: its signing key, its KEM key, and the
/// Orchard key of its mailbox. None is a wallet key, and none can spend.
pub struct Identity {
    signing: SigningKey,
    kem: KemSecretKey,
    mailbox: Zeroizing<[u8; 32]>,
    card: Card,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityFile {
    format: String,
    warning: String,
    name: String,
    signing_secret: Zeroizing<String>,
    kem_secret: Zeroizing<String>,
    /// The epoch and expiry of the KEM key, and the card's signature, kept so
    /// that the card stays the same: ML-DSA signatures are randomized.
    kem_epoch: u32,
    kem_not_after: u64,
    card_signature: String,
    mailbox_secret: Zeroizing<String>,
}

impl Identity {
    /// A fresh identity. Its KEM key, of epoch 0, may be encrypted to for
    /// [`KEM_KEY_LIFETIME`] from now.
    pub fn generate(name: &str) -> Result<Self, IdentityError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        Self::generate_at(name, now)
    }

    /// [`Identity::generate`], at the Unix time `now`.
    pub fn generate_at(name: &str, now: u64) -> Result<Self, IdentityError> {
        let signing = SigningKey::generate()?;
        let kem = KemSecretKey::generate()?;
        let validity = (0, now.saturating_add(KEM_KEY_LIFETIME));
        loop {
            let mut mailbox = Zeroizing::new([0u8; 32]);
            getrandom::fill(mailbox.as_mut()).map_err(|_| OsRandomFailed)?;
            // Almost every string is a valid Orchard spending key; try again if not.
            if bool::from(SpendingKey::from_bytes(*mailbox).is_some()) {
                return Self::from_parts(name, signing, kem, validity, None, mailbox);
            }
        }
    }

    /// `validity` is the epoch and expiry of the KEM key. `signature` is the
    /// stored signature of the card, or `None` to sign it now.
    fn from_parts(
        name: &str,
        signing: SigningKey,
        kem: KemSecretKey,
        (epoch, not_after): (u32, u64),
        signature: Option<Vec<u8>>,
        mailbox: Zeroizing<[u8; 32]>,
    ) -> Result<Self, IdentityError> {
        let address = messenger(&mailbox)?
            .address(0)
            .ok_or_else(|| IdentityError::Mailbox("no address".into()))?;
        let key = signing.verifying_key();
        let terms = KemTerms {
            key: kem.public_key().clone(),
            epoch,
            not_after,
        };
        let signature = match signature {
            Some(signature) => signature,
            None => {
                if !valid_name(name) {
                    return Err(IdentityError::Name);
                }
                check_mailbox(&address)?;
                let statement =
                    card_statement(&fingerprint_of(&key), name, address.as_bytes(), &terms);
                signing.sign(CARD_CONTEXT, &statement)?
            }
        };
        let card = Card::new(name.to_owned(), key, address, terms, signature)?;
        Ok(Identity {
            signing,
            kem,
            mailbox,
            card,
        })
    }

    /// The public half.
    pub fn card(&self) -> &Card {
        &self.card
    }

    /// The signing key.
    pub fn signing(&self) -> &SigningKey {
        &self.signing
    }

    /// The KEM key that frames to this cosigner are encrypted to.
    pub fn kem(&self) -> &KemSecretKey {
        &self.kem
    }

    /// The Post identity that reads the mailbox.
    pub fn messenger(&self) -> Result<zunker_client::sdk::Identity, IdentityError> {
        messenger(&self.mailbox)
    }

    /// Reads an identity file.
    pub fn from_json(text: &str) -> Result<Self, IdentityError> {
        let bad = |e: String| IdentityError::Format(IDENTITY_FORMAT, e);
        let format: FormatOnly = serde_json::from_str(text).map_err(|e| bad(e.to_string()))?;
        match format.format.as_str() {
            IDENTITY_FORMAT => {}
            old if OLD_IDENTITY_FORMATS.contains(&old) => {
                return Err(IdentityError::OldVersion("identity file"))
            }
            _ => return Err(bad(format.format)),
        }
        let file: IdentityFile = serde_json::from_str(text).map_err(|e| bad(e.to_string()))?;
        let mut signing = Zeroizing::new([0u8; 64]);
        let mut kem = Zeroizing::new([0u8; KEM_SECRET_LEN]);
        let mut mailbox = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(file.signing_secret.as_bytes(), signing.as_mut())
            .map_err(|_| bad("signing_secret".into()))?;
        hex::decode_to_slice(file.kem_secret.as_bytes(), kem.as_mut())
            .map_err(|_| bad("kem_secret".into()))?;
        hex::decode_to_slice(file.mailbox_secret.as_bytes(), mailbox.as_mut())
            .map_err(|_| bad("mailbox_secret".into()))?;
        let signature =
            hex::decode(&file.card_signature).map_err(|_| bad("card_signature".into()))?;
        Self::from_parts(
            &file.name,
            SigningKey::from_bytes(&signing),
            KemSecretKey::from_bytes(&kem).ok_or(IdentityError::KemKey)?,
            (file.kem_epoch, file.kem_not_after),
            Some(signature),
            mailbox,
        )
    }

    /// The identity file, which holds secrets.
    pub fn to_json(&self) -> Zeroizing<String> {
        Zeroizing::new(
            serde_json::to_string_pretty(&IdentityFile {
                format: IDENTITY_FORMAT.into(),
                warning: "SECRET. Whoever has this file can act as this cosigner on the channel."
                    .into(),
                name: self.card.name.clone(),
                signing_secret: Zeroizing::new(hex::encode(&self.signing.to_bytes()[..])),
                kem_secret: Zeroizing::new(hex::encode(&self.kem.to_bytes()[..])),
                kem_epoch: self.card.kem.epoch,
                kem_not_after: self.card.kem.not_after,
                card_signature: hex::encode(&self.card.signature),
                mailbox_secret: Zeroizing::new(hex::encode(&self.mailbox[..])),
            })
            .expect("strings serialize"),
        )
    }
}

fn messenger(secret: &[u8; 32]) -> Result<zunker_client::sdk::Identity, IdentityError> {
    let bad = |e: String| IdentityError::Mailbox(e);
    let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes(*secret))
        .ok_or_else(|| bad("invalid mailbox secret".into()))?;
    let ivk = Zeroizing::new(FullViewingKey::from(&sk).to_ivk(Scope::External).to_bytes());
    zunker_client::sdk::Identity::from_orchard_ivk(&ivk, vec![0]).map_err(|e| bad(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_round_trip_and_the_fingerprint_is_the_signing_key_alone() {
        let (a, b) = (
            Identity::generate("Alice").unwrap(),
            Identity::generate("Bob").unwrap(),
        );
        let again = Identity::from_json(&a.to_json()).unwrap();
        let card = Card::from_json(&a.card().to_json()).unwrap();
        let fp = a.card().fingerprint();
        assert_eq!(again.card().fingerprint(), fp);
        // The stored signature keeps the card the same, byte for byte.
        assert_eq!(again.card().to_json(), a.card().to_json());
        assert_eq!(
            again.kem().public_key().as_bytes(),
            a.kem().public_key().as_bytes()
        );
        assert_eq!(card.fingerprint(), fp);
        assert_eq!(fp.grouped().parse::<Fingerprint>().unwrap(), fp);
        assert_eq!(
            fp.0,
            hash(b"ZCosignIdentity3", &[a.card().key().as_bytes()])
        );
        assert_ne!(fingerprint_of(b.card().key()), fp);
        // The name and the transport address are not in the fingerprint, but
        // the card's signature covers them.
        let statement = a.card().statement();
        assert_eq!(statement[..32], fp.0);
        assert_eq!(statement[32], 5);
        assert_eq!(&statement[33..38], b"Alice");
        let address = a.card().transport_address();
        assert_eq!(
            statement[38..40],
            u16::try_from(address.len()).unwrap().to_le_bytes()
        );
        assert_eq!(statement[40..40 + address.len()], *address);
        assert_eq!(statement.len(), 32 + 1 + 5 + 2 + address.len() + 32 + 4 + 8);
    }

    /// A card file with one field replaced.
    fn with(card: &Card, field: &str, value: String) -> String {
        let mut json: serde_json::Value = serde_json::from_str(&card.to_json()).unwrap();
        json[field] = serde_json::Value::String(value);
        json.to_string()
    }

    #[test]
    fn a_card_field_that_is_not_signed_is_rejected() {
        let (a, b) = (
            Identity::generate("Alice").unwrap(),
            Identity::generate("Bob").unwrap(),
        );
        let card = a.card();
        let not_signed = Err(IdentityError::KemKeyNotSigned);
        let hex_kem = |i: &Identity| hex::encode(i.kem().public_key().as_bytes());
        // Bob's KEM key, name or transport address on Alice's card.
        for (field, value) in [
            ("kem_key", hex_kem(&b)),
            ("name", "Bob".to_owned()),
            (
                "transport_address",
                hex::encode(b.card().transport_address()),
            ),
        ] {
            let swapped = with(card, field, value);
            assert_eq!(Card::from_json(&swapped).map(|_| ()), not_signed, "{field}");
        }
        // Bob's signature on Alice's card.
        let text = with(card, "signature", hex::encode(&b.card().signature));
        assert_eq!(Card::from_json(&text).map(|_| ()), not_signed);
        // No signature, a truncated one, a flipped bit.
        let sig = card.signature.clone();
        for bad in [Vec::new(), sig[1..].to_vec(), {
            let mut s = sig.clone();
            s[100] ^= 1;
            s
        }] {
            let text = with(card, "signature", hex::encode(bad));
            assert_eq!(Card::from_json(&text).map(|_| ()), not_signed);
        }
        // Signed by Alice's key, but over Bob's fingerprint, or in another context.
        let over_bob = card_statement(
            &b.card().fingerprint(),
            card.name(),
            card.transport_address(),
            &card.kem,
        );
        let over_bob = a.signing().sign(CARD_CONTEXT, &over_bob).unwrap();
        let other_context = a
            .signing()
            .sign(b"zunker-cosign/v3/frame", &card.statement())
            .unwrap();
        for bad in [over_bob, other_context] {
            let text = with(card, "signature", hex::encode(bad));
            assert_eq!(Card::from_json(&text).map(|_| ()), not_signed);
        }
        // A card without the field at all is not a card of this version.
        let mut json: serde_json::Value = serde_json::from_str(&card.to_json()).unwrap();
        json.as_object_mut().unwrap().remove("signature");
        assert!(matches!(
            Card::from_json(&json.to_string()),
            Err(IdentityError::Format(..))
        ));
        // The identity file's stored signature is checked too.
        let mut file: serde_json::Value = serde_json::from_str(&a.to_json()).unwrap();
        file["card_signature"] = hex::encode(&b.card().signature).into();
        assert!(matches!(
            Identity::from_json(&file.to_string()),
            Err(IdentityError::KemKeyNotSigned)
        ));
        assert!(Card::from_json(&card.to_json()).is_ok());
    }

    /// The expiry of the KEM key is signed, and its epoch must be 0.
    #[test]
    fn the_kem_epoch_is_zero_and_the_expiry_is_signed() {
        let a = Identity::generate_at("Alice", 1_000).unwrap();
        let card = a.card();
        assert_eq!(card.kem_epoch(), 0);
        assert_eq!(card.kem_not_after(), 1_000 + KEM_KEY_LIFETIME);
        let mut json: serde_json::Value = serde_json::from_str(&card.to_json()).unwrap();
        json["kem_not_after"] = (card.kem_not_after() + 1).into();
        assert_eq!(
            Card::from_json(&json.to_string()).map(|_| ()),
            Err(IdentityError::KemKeyNotSigned)
        );
        // Any other epoch is refused with an error that says so, signed or not.
        for epoch in [1u32, u32::MAX] {
            let mut json: serde_json::Value = serde_json::from_str(&card.to_json()).unwrap();
            json["kem_epoch"] = epoch.into();
            assert_eq!(
                Card::from_json(&json.to_string()).map(|_| ()),
                Err(IdentityError::KemEpoch(epoch))
            );
            let terms = KemTerms {
                epoch,
                ..card.kem.clone()
            };
            let signed = a
                .signing()
                .sign(
                    CARD_CONTEXT,
                    &card_statement(
                        &card.fingerprint(),
                        card.name(),
                        card.transport_address(),
                        &terms,
                    ),
                )
                .unwrap();
            json["signature"] = hex::encode(signed).into();
            assert_eq!(
                Card::from_json(&json.to_string()).map(|_| ()),
                Err(IdentityError::KemEpoch(epoch))
            );
        }
        let statement = card.statement();
        let tail = &statement[statement.len() - 44..];
        assert_eq!(tail[..32], card.kem_key().hash());
        assert_eq!(tail[32..36], 0u32.to_le_bytes());
        assert_eq!(tail[36..], card.kem_not_after().to_le_bytes());
        let again = Identity::from_json(&a.to_json()).unwrap();
        assert_eq!(again.card().kem_not_after(), card.kem_not_after());
    }

    #[test]
    fn transport_addresses_are_bounded() {
        assert!(check_mailbox("").is_err());
        assert!(check_mailbox(&"u".repeat(MAX_TRANSPORT_ADDRESS + 1)).is_err());
        assert!(check_mailbox("not an address").is_err());
        let a = Identity::generate("Alice").unwrap();
        assert!(check_mailbox(a.card().mailbox()).is_ok());
        let text = with(a.card(), "transport_address", "zz".into());
        assert!(matches!(
            Card::from_json(&text),
            Err(IdentityError::Mailbox(_))
        ));
    }

    /// A card whose KEM key has a degenerate half is refused before its
    /// signature is even looked at: X25519 all zero, or ML-KEM `t̂` all zero.
    #[test]
    fn a_card_with_a_degenerate_kem_key_is_refused() {
        let a = Identity::generate("Alice").unwrap();
        let good = *a.card().kem_key().as_bytes();
        let mut zero_x = good;
        zero_x[1184..].fill(0);
        let mut zero_t = good;
        zero_t[..1152].fill(0);
        for bad in [zero_x, zero_t] {
            let text = with(a.card(), "kem_key", hex::encode(bad));
            assert_eq!(
                Card::from_json(&text).map(|_| ()),
                Err(IdentityError::KemKey)
            );
        }
    }

    #[test]
    fn cards_and_identities_of_earlier_formats_are_refused_clearly() {
        let a = Identity::generate("Alice").unwrap();
        for (card, identity) in OLD_CARD_FORMATS.iter().zip(OLD_IDENTITY_FORMATS) {
            let old_card = with(a.card(), "format", (*card).into());
            assert_eq!(
                Card::from_json(&old_card).map(|_| ()),
                Err(IdentityError::OldVersion("card"))
            );
            let mut file: serde_json::Value = serde_json::from_str(&a.to_json()).unwrap();
            file["format"] = identity.into();
            assert!(matches!(
                Identity::from_json(&file.to_string()),
                Err(IdentityError::OldVersion("identity file"))
            ));
        }
    }

    #[test]
    fn names_that_could_mislead_are_refused() {
        for bad in [
            "",
            " a",
            "a ",
            "-x",
            "..",
            "a/b",
            "a\nb",
            "a\u{202E}b",
            &"x".repeat(33),
        ] {
            assert!(!valid_name(bad), "{bad:?}");
        }
        assert!(valid_name("Treasury 2026"));
    }
}
