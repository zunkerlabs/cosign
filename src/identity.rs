//! A cosigner's long-term identity, the card it gives to the others, and the
//! fingerprint they compare. SPEC.md section 3.

use std::fmt;

use orchard::keys::{FullViewingKey, Scope, SpendingKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;
use zunker_client::orchard_receiver;

use crate::composite::{OsRandomFailed, SigningKey, VerifyingKey};
use crate::wire::{hash, id32};

const CARD_FORMAT: &str = "zunker-cosign-card-1";
const IDENTITY_FORMAT: &str = "zunker-cosign-identity-1";

id32! {
    /// The hash of everything on a card. Cosigners compare it out of band, once.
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
    /// The mailbox address on the card is not a testnet Unified Address with an Orchard receiver.
    #[error("the card has an unusable mailbox address: {0}")]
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

/// The public half of an identity.
#[derive(Clone)]
pub struct Card {
    name: String,
    key: VerifyingKey,
    mailbox: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CardFile {
    format: String,
    name: String,
    signing_key: String,
    mailbox: String,
}

impl Card {
    fn new(name: String, key: VerifyingKey, mailbox: String) -> Result<Self, IdentityError> {
        if !valid_name(&name) {
            return Err(IdentityError::Name);
        }
        orchard_receiver(&mailbox).map_err(|e| IdentityError::Mailbox(e.to_string()))?;
        Ok(Card { name, key, mailbox })
    }

    /// The name the cosigner chose. It is covered by the fingerprint.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The key that signs its messages.
    pub fn key(&self) -> &VerifyingKey {
        &self.key
    }

    /// The address whose Contact Mailbox receives its messages.
    pub fn mailbox(&self) -> &str {
        &self.mailbox
    }

    /// BLAKE2b-256 over the name, the signing key and the mailbox address.
    pub fn fingerprint(&self) -> Fingerprint {
        let name = self.name.as_bytes();
        Fingerprint(hash(
            b"ZCosignIdentity1",
            &[
                &[u8::try_from(name.len()).expect("checked by valid_name")],
                name,
                self.key.as_bytes(),
                self.mailbox.as_bytes(),
            ],
        ))
    }

    /// Reads a card file. The result is untrusted until its fingerprint was compared.
    pub fn from_json(text: &str) -> Result<Self, IdentityError> {
        let file: CardFile = serde_json::from_str(text)
            .map_err(|e| IdentityError::Format(CARD_FORMAT, e.to_string()))?;
        if file.format != CARD_FORMAT {
            return Err(IdentityError::Format(CARD_FORMAT, file.format));
        }
        let key = hex::decode(&file.signing_key)
            .ok()
            .and_then(|b| VerifyingKey::from_bytes(&b))
            .ok_or(IdentityError::Key)?;
        Card::new(file.name, key, file.mailbox)
    }

    /// The card file. It does not contain the fingerprint: that has to come from
    /// the cosigner over another channel.
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(&CardFile {
            format: CARD_FORMAT.into(),
            name: self.name.clone(),
            signing_key: hex::encode(self.key.as_bytes()),
            mailbox: self.mailbox.clone(),
        })
        .expect("strings serialize")
    }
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

/// A cosigner's secret identity: its signing key, and the Orchard key of its mailbox.
/// Neither is a wallet key, and neither can spend.
pub struct Identity {
    signing: SigningKey,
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
    mailbox_secret: Zeroizing<String>,
}

impl Identity {
    /// A fresh identity.
    pub fn generate(name: &str) -> Result<Self, IdentityError> {
        let signing = SigningKey::generate()?;
        loop {
            let mut mailbox = Zeroizing::new([0u8; 32]);
            getrandom::fill(mailbox.as_mut()).map_err(|_| OsRandomFailed)?;
            // Almost every string is a valid Orchard spending key; try again if not.
            if bool::from(SpendingKey::from_bytes(*mailbox).is_some()) {
                return Self::from_parts(name, signing, mailbox);
            }
        }
    }

    fn from_parts(
        name: &str,
        signing: SigningKey,
        mailbox: Zeroizing<[u8; 32]>,
    ) -> Result<Self, IdentityError> {
        let address = messenger(&mailbox)?
            .address(0)
            .ok_or_else(|| IdentityError::Mailbox("no address".into()))?;
        let card = Card::new(name.to_owned(), signing.verifying_key(), address)?;
        Ok(Identity {
            signing,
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

    /// The Post identity that reads the mailbox.
    pub fn messenger(&self) -> Result<zunker_client::sdk::Identity, IdentityError> {
        messenger(&self.mailbox)
    }

    /// Reads an identity file.
    pub fn from_json(text: &str) -> Result<Self, IdentityError> {
        let bad = |e: String| IdentityError::Format(IDENTITY_FORMAT, e);
        let file: IdentityFile = serde_json::from_str(text).map_err(|e| bad(e.to_string()))?;
        if file.format != IDENTITY_FORMAT {
            return Err(bad(file.format));
        }
        let mut signing = Zeroizing::new([0u8; 64]);
        let mut mailbox = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(file.signing_secret.as_bytes(), signing.as_mut())
            .map_err(|_| bad("signing_secret".into()))?;
        hex::decode_to_slice(file.mailbox_secret.as_bytes(), mailbox.as_mut())
            .map_err(|_| bad("mailbox_secret".into()))?;
        Self::from_parts(&file.name, SigningKey::from_bytes(&signing), mailbox)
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
    fn files_round_trip_and_every_card_field_changes_the_fingerprint() {
        let (a, b) = (
            Identity::generate("Alice").unwrap(),
            Identity::generate("Bob").unwrap(),
        );
        let again = Identity::from_json(&a.to_json()).unwrap();
        let card = Card::from_json(&a.card().to_json()).unwrap();
        let fp = a.card().fingerprint();
        assert_eq!(again.card().fingerprint(), fp);
        assert_eq!(card.fingerprint(), fp);
        assert_eq!(fp.grouped().parse::<Fingerprint>().unwrap(), fp);
        for (name, key, mailbox) in [
            ("Alicf", a.card().key(), a.card().mailbox()),
            ("Alice", b.card().key(), a.card().mailbox()),
            ("Alice", a.card().key(), b.card().mailbox()),
        ] {
            let other = Card::new(name.into(), key.clone(), mailbox.into()).unwrap();
            assert_ne!(other.fingerprint(), fp);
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
