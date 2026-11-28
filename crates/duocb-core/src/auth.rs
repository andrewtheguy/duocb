//! Persistent configure-mode identity and portable signed peer cards.
//!
//! These credentials are deliberately unrelated to iroh's endpoint key. An
//! [`Identity`] authenticates a duocb installation for its lifetime; iroh keys
//! are short-lived transport identities used only to establish QUIC.
//!
//! An [`IdentityCard`] — the token one device hands another to be trusted —
//! carries a mandatory signed validity window, `not_before` to `not_after`,
//! spanning [`CARD_TTL_SECS`] like an X.509 certificate. A card crosses the
//! wire only while being handed over: either by copy-paste, or over a card-setup
//! session, where a PIN-authenticated connection carries it and the user
//! confirms the [`pairing_code`] over both keys before it is stored (see
//! `crate::card_exchange`). It never travels during a clipboard session — that
//! handshake carries raw public keys — so the window is enforced by each side
//! against its own stored copy: pairing is refused once that copy lapses, and
//! the only way back is for the owner to hand over a fresh card.

use anyhow::{Context, Result};
use nostr_sdk::prelude::secp256k1::Message;
use nostr_sdk::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::identity::{display_identity, split_display_identity, validate_name};

pub const MAX_TRUSTED_PEERS: usize = 128;
pub const MAX_CARD_SIZE: usize = 2 * 1024;
pub const IDENTITY_CARD_KIND: u16 = 30382;
const IDENTITY_CARD_DTAG: &str = "duocb:identity-card:v4";
const IDENTITY_CARD_VERSION: u32 = 4;
const AUTH_SIGNATURE_DOMAIN: &[u8] = b"duocb:key-auth:v3\0";

/// How long a freshly minted card stays usable. Trust is not permanent: a
/// pairing that nobody refreshes lapses on its own, and there is no renewal
/// path other than the owner handing over a new card.
pub const CARD_TTL_SECS: u64 = 30 * 24 * 60 * 60;
/// A card whose `not_before` is slightly in the future — the peer's clock runs
/// fast — is still honoured within this window. Beyond it the card is not yet
/// valid: a reader whose clock is far in the past must not accept a card that,
/// by the card's own signed window, has not started, any more than one that
/// has ended. This also bounds how far a fast issuer clock can stretch a
/// card's real lifetime.
pub const CLOCK_SKEW_GRACE_SECS: u64 = 5 * 60;
/// Re-mint the local self-card once it has less than this left, so the card the
/// user copies always has most of its life ahead of it.
pub const CARD_RENEW_BEFORE_SECS: u64 = 7 * 24 * 60 * 60;

/// Seconds since the Unix epoch, the clock every card validity window is judged against.
pub fn unix_now() -> u64 {
    Timestamp::now().as_secs()
}

/// Domain separator for [`key_fingerprint`], so the digest can never collide
/// with any other hash this crate takes over a public key.
const FINGERPRINT_DOMAIN: &[u8] = b"duocb:key-fingerprint:v1\0";
/// Bytes of digest kept in a fingerprint. 80 bits: enough that forging a key
/// with a matching fingerprint is a 2^80 second-preimage search, short enough
/// that a human will actually read all of it off two screens.
const FINGERPRINT_BYTES: usize = 10;

/// The human-comparable fingerprint of an application public key: what the
/// trusted-peer rows show, and one half of the [`pairing_code`] compared
/// during card setup.
///
/// Taken over the **32-byte public key**, not the card: a card's validity
/// window and signature change every time its owner re-mints it, while local trust is
/// keyed on the public key. Fingerprinting the key means the value stays put
/// across renewals, so it can also be re-checked out of band long after pairing.
pub fn key_fingerprint(key: &PublicKey) -> String {
    let mut hasher = Sha256::new();
    hasher.update(FINGERPRINT_DOMAIN);
    hasher.update(key.to_bytes());
    let digest = hasher.finalize();
    digest[..FINGERPRINT_BYTES]
        .chunks(2)
        .map(|pair| format!("{:02X}{:02X}", pair[0], pair[1]))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The single pairing code both devices show during card setup: the two keys'
/// [`key_fingerprint`]s laid end to end, lower key first. Order-normalizing
/// makes the rendering a pure function of the *pair*, so both screens show the
/// same ten groups and the user compares one value instead of cross-checking
/// two per-device fingerprints.
///
/// Deliberately a **concatenation** of per-key fingerprints, never a hash over
/// both keys. Each half depends on exactly one key, so an interposer that sits
/// in the middle must forge a second preimage against each side's fixed 2^80
/// target separately. The total generic work is still on the order of 2^80,
/// not 2^160: a 160-bit combined digest would also permit a collision-style
/// search in roughly 2^80 work. Concatenation is used because it keeps each
/// displayed half attributable to one key and reuses the fingerprints shown
/// elsewhere, not to claim 160 bits of security.
///
/// Two copies of one key are refused: both halves would be the same
/// fingerprint, so the "comparison" would match while checking nothing — the
/// only way to be handed such a pair is a caller mistake or a peer echoing
/// this device's own card back.
pub fn pairing_code(a: &PublicKey, b: &PublicKey) -> Result<String> {
    anyhow::ensure!(a != b, "a pairing code needs two distinct keys");
    let (low, high) = if a.to_bytes() <= b.to_bytes() {
        (a, b)
    } else {
        (b, a)
    };
    Ok(format!(
        "{} {}",
        key_fingerprint(low),
        key_fingerprint(high)
    ))
}

/// Persisted, application-level identity. Debug output never exposes the secret.
#[derive(Clone)]
pub struct Identity {
    keys: Keys,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("public_key", &self.keys.public_key())
            .finish()
    }
}

impl PartialEq for Identity {
    fn eq(&self, other: &Self) -> bool {
        self.public_key() == other.public_key()
    }
}

impl Eq for Identity {}

impl Identity {
    pub fn generate() -> Self {
        Self {
            keys: Keys::generate(),
        }
    }

    pub fn parse_nsec(input: &str) -> Result<Self> {
        let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
        if !compact.starts_with("nsec1") {
            anyhow::bail!("identity private key must be an nsec");
        }
        let keys = Keys::parse(&compact).context("invalid identity private key")?;
        Ok(Self { keys })
    }

    pub fn to_nsec(&self) -> String {
        self.keys
            .secret_key()
            .to_bech32()
            .expect("a valid secret key always has a bech32 representation")
    }

    pub fn public_key(&self) -> PublicKey {
        self.keys.public_key()
    }

    pub fn to_npub(&self) -> String {
        self.public_key()
            .to_bech32()
            .expect("a valid public key always has a bech32 representation")
    }

    pub fn keys(&self) -> &Keys {
        &self.keys
    }

    /// Mint a card valid for [`CARD_TTL_SECS`] from now.
    pub fn card(&self, name: &str, suffix: &str) -> Result<IdentityCard> {
        self.card_valid_from(name, suffix, unix_now())
    }

    /// Mint a card whose validity window opens at an explicit time. Backdating
    /// one past [`CARD_TTL_SECS`] is how tests produce an expired card without
    /// waiting, and post-dating one produces a not-yet-valid card; production
    /// code wants [`Self::card`].
    pub fn card_valid_from(
        &self,
        name: &str,
        suffix: &str,
        not_before: u64,
    ) -> Result<IdentityCard> {
        validate_name(name)?;
        let name = display_identity(name, suffix);
        split_display_identity(&name)?;
        let not_after = not_before + CARD_TTL_SECS;
        let content = serde_json::to_string(&CardContent {
            version: IDENTITY_CARD_VERSION,
            name,
            not_before,
            not_after,
        })
        .context("serializing identity card")?;
        // The event time is pinned to the start of the window rather than left
        // to the builder's clock, so the card has exactly one signed opening
        // time, which `from_event` re-checks on the other side.
        let event = EventBuilder::new(Kind::from_u16(IDENTITY_CARD_KIND), content)
            .tags([
                Tag::identifier(IDENTITY_CARD_DTAG),
                Tag::expiration(Timestamp::from_secs(not_after)),
            ])
            .custom_created_at(Timestamp::from_secs(not_before))
            .sign_with_keys(&self.keys)
            .context("signing identity card")?;
        IdentityCard::from_event(event)
    }

    pub fn sign_auth(&self, transcript: &[u8]) -> String {
        let message = Message::from_digest(auth_digest(transcript));
        self.keys.sign_schnorr(&message).to_string()
    }
}

fn auth_digest(transcript: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(AUTH_SIGNATURE_DOMAIN);
    hasher.update(transcript);
    hasher.finalize().into()
}

pub fn verify_auth_signature(
    public_key: PublicKey,
    transcript: &[u8],
    signature: &str,
) -> Result<()> {
    let signature: Signature = signature
        .parse()
        .context("authentication proof is not a Schnorr signature")?;
    let xonly = public_key
        .xonly()
        .context("authentication public key is invalid")?;
    let message = Message::from_digest(auth_digest(transcript));
    SECP256K1
        .verify_schnorr(&signature, &message, &xonly)
        .context("authentication proof did not verify")
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CardContent {
    version: u32,
    name: String,
    /// Start of the signed validity window, absolute Unix seconds. Mandatory:
    /// a reader must be able to tell that a card has not started, not only
    /// that it has ended, or a clock set far in the past would accept every
    /// card ever issued.
    not_before: u64,
    /// End of the signed validity window, absolute Unix seconds. Mandatory.
    not_after: u64,
}

/// A verified portable identity card.
///
/// Parsing is deliberately clock-free: it proves the card is well formed and
/// authentic, never that it is current. The window is a separate decision
/// made by [`Self::is_valid_at`] at the points that act on trust, so a lapsed
/// card still loads from disk and can be shown to the user instead of silently
/// vanishing from the config.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityCard {
    event: Event,
    name: String,
    not_before: u64,
    not_after: u64,
}

impl IdentityCard {
    fn from_event(event: Event) -> Result<Self> {
        event
            .verify()
            .context("identity card signature is invalid")?;
        if event.kind != Kind::from_u16(IDENTITY_CARD_KIND) {
            anyhow::bail!("identity card has the wrong event kind");
        }
        if event.tags.identifier() != Some(IDENTITY_CARD_DTAG) {
            anyhow::bail!("identity card has the wrong identifier");
        }
        let content: CardContent =
            serde_json::from_str(&event.content).context("identity card payload is invalid")?;
        if content.version != IDENTITY_CARD_VERSION {
            anyhow::bail!("identity card version {} is unsupported", content.version);
        }
        split_display_identity(&content.name)?;
        // Window checks that compare only signed fields against each other, so
        // parsing stays deterministic and independent of the local clock.
        if content.not_after <= content.not_before {
            anyhow::bail!("identity card validity window ends no later than it starts");
        }
        if content.not_after - content.not_before > CARD_TTL_SECS {
            anyhow::bail!("identity card claims a lifetime longer than {CARD_TTL_SECS} seconds");
        }
        // The event's own timestamp and NIP-40 tag are redundant with the
        // payload, but only if they agree: a card must not read as having one
        // window to one reader and another to a reader that happens to trust
        // the envelope instead of the body.
        if event.created_at.as_secs() != content.not_before {
            anyhow::bail!("identity card event time does not match its validity start");
        }
        if event.tags.expiration().map(Timestamp::as_secs) != Some(content.not_after) {
            anyhow::bail!("identity card expiration tag does not match its validity end");
        }
        let card = Self {
            event,
            name: content.name,
            not_before: content.not_before,
            not_after: content.not_after,
        };
        if card.encode().len() > MAX_CARD_SIZE {
            anyhow::bail!("identity card exceeds {MAX_CARD_SIZE} bytes");
        }
        Ok(card)
    }

    pub fn parse(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        if trimmed.len() > MAX_CARD_SIZE {
            anyhow::bail!("identity card exceeds {MAX_CARD_SIZE} bytes");
        }
        let event = Event::from_json(trimmed).context("identity card is not valid JSON")?;
        Self::from_event(event)
    }

    pub fn encode(&self) -> String {
        self.event.as_json()
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn short_name(&self) -> &str {
        split_display_identity(&self.name)
            .expect("verified identity-card name remains valid")
            .0
    }

    pub fn suffix(&self) -> &str {
        split_display_identity(&self.name)
            .expect("verified identity-card name remains valid")
            .1
    }

    pub fn public_key(&self) -> PublicKey {
        self.event.pubkey
    }

    pub fn npub(&self) -> String {
        self.public_key()
            .to_bech32()
            .expect("verified public key is encodable")
    }

    /// This card's [`key_fingerprint`] — the value the user cross-checks against
    /// the other device before importing.
    pub fn fingerprint(&self) -> String {
        key_fingerprint(&self.public_key())
    }

    /// Start of the signed validity window (Unix seconds).
    pub fn not_before(&self) -> u64 {
        self.not_before
    }

    /// End of the signed validity window (Unix seconds); the card is unusable
    /// from this second on.
    pub fn not_after(&self) -> u64 {
        self.not_after
    }

    /// Whether `now` (Unix seconds) falls inside the signed validity window:
    /// `not_before <= now < not_after`, with [`CLOCK_SKEW_GRACE_SECS`] of
    /// tolerance on the opening edge only.
    ///
    /// Both edges are checked against the caller's clock. A clock set far in
    /// the past would otherwise pass every card, including ones that ended
    /// years ago, because it never reaches their `not_after`; and a peer whose
    /// clock is years fast could otherwise mint a card that outlives the
    /// policy by exactly that skew, since `from_event` bounds the lifetime
    /// only relative to the card's own `not_before`.
    pub fn is_valid_at(&self, now: u64) -> bool {
        !self.is_not_yet_valid_at(now) && now < self.not_after
    }

    /// Whether the window has not opened yet at `now`, beyond the skew grace.
    /// Distinct from expiry so the user can be told the likely cause — a
    /// clock that is wrong on one of the two devices — instead of being sent
    /// to fetch a fresh card that would fail the same way.
    pub fn is_not_yet_valid_at(&self, now: u64) -> bool {
        self.not_before > now.saturating_add(CLOCK_SKEW_GRACE_SECS)
    }

    /// `!`[`Self::is_valid_at`] against the local clock: the card is outside
    /// its window, on either side.
    pub fn is_expired(&self) -> bool {
        !self.is_valid_at(unix_now())
    }

    /// [`Self::is_not_yet_valid_at`] against the local clock.
    pub fn is_not_yet_valid(&self) -> bool {
        self.is_not_yet_valid_at(unix_now())
    }

    /// Seconds of life left at `now`; zero whenever the card is unusable.
    pub fn remaining_secs_at(&self, now: u64) -> u64 {
        if self.is_valid_at(now) {
            self.not_after - now
        } else {
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_nsec_round_trip_and_card_verifies() {
        let identity = Identity::generate();
        let restored = Identity::parse_nsec(&identity.to_nsec()).unwrap();
        assert_eq!(identity.public_key(), restored.public_key());
        assert_eq!(identity.to_npub(), restored.to_npub());

        let card = identity.card("mac-book", "a7B2c3D4").unwrap();
        let parsed = IdentityCard::parse(&card.encode()).unwrap();
        assert_eq!(parsed.name(), "mac-book_a7B2c3D4");
        assert_eq!(parsed.short_name(), "mac-book");
        assert_eq!(parsed.suffix(), "a7B2c3D4");
        assert_eq!(parsed.public_key(), identity.public_key());
        assert_eq!(parsed.not_after(), parsed.not_before() + CARD_TTL_SECS);
        assert!(!parsed.is_expired());
    }

    /// The fingerprint the user cross-checks is a pure function of the public
    /// key, so re-minting a card — which changes its window and signature,
    /// and therefore its bytes — must leave the displayed value untouched.
    /// Otherwise every renewal would look to the user like a different device.
    #[test]
    fn fingerprint_is_key_bound_and_survives_a_card_renewal() {
        let identity = Identity::generate();
        let early = identity
            .card_valid_from("mac-book", "a7B2c3D4", 1_700_000_000)
            .unwrap();
        let renewed = identity
            .card_valid_from("mac-book", "a7B2c3D4", 1_700_000_000 + CARD_TTL_SECS)
            .unwrap();
        assert_ne!(early.encode(), renewed.encode(), "a renewal is a new card");
        assert_eq!(early.fingerprint(), renewed.fingerprint());
        assert_eq!(early.fingerprint(), key_fingerprint(&identity.public_key()));

        // A rename does not change the key, so it does not change the value the
        // user compares either.
        let renamed = identity.card("desktop", "a7B2c3D4").unwrap();
        assert_eq!(renamed.fingerprint(), early.fingerprint());

        // Distinct identities are distinguishable.
        let other = Identity::generate();
        assert_ne!(
            key_fingerprint(&identity.public_key()),
            key_fingerprint(&other.public_key())
        );
    }

    /// The rendering is what a human reads off two screens: fixed width, one
    /// case, and grouped so a mismatch in the middle is actually noticeable.
    #[test]
    fn fingerprint_is_grouped_uppercase_hex_of_a_fixed_width() {
        let fp = key_fingerprint(&Identity::generate().public_key());
        let groups: Vec<&str> = fp.split(' ').collect();
        assert_eq!(groups.len(), FINGERPRINT_BYTES / 2);
        assert!(groups.iter().all(|g| g.len() == 4));
        assert!(
            fp.chars()
                .all(|c| c == ' ' || c.is_ascii_digit() || c.is_ascii_uppercase()),
            "unexpected characters in {fp}"
        );
        assert!(
            fp.chars()
                .filter(|c| *c != ' ')
                .all(|c| c.is_ascii_hexdigit())
        );
        // 80 bits shown, so an impostor faces a 2^80 second preimage.
        assert_eq!(FINGERPRINT_BYTES * 8, 80);
    }

    /// Both devices compute the code over the same pair of keys, so the two
    /// renderings must be byte-identical regardless of which side is "self" —
    /// that identity is the whole point of showing one value.
    #[test]
    fn pairing_code_is_the_same_on_both_screens() {
        let a = Identity::generate();
        let b = Identity::generate();
        let code = pairing_code(&a.public_key(), &b.public_key()).unwrap();
        assert_eq!(
            code,
            pairing_code(&b.public_key(), &a.public_key()).unwrap()
        );

        // Ten groups of four upper-hex characters: the two 80-bit per-key
        // fingerprints end to end, in the same rendering the user already
        // reads off the trusted-peer rows.
        let groups: Vec<&str> = code.split(' ').collect();
        assert_eq!(groups.len(), 2 * (FINGERPRINT_BYTES / 2));
        assert!(
            groups
                .iter()
                .all(|g| g.len() == 4 && g.chars().all(|c| c.is_ascii_hexdigit()))
        );
    }

    /// The code is a concatenation of the per-key fingerprints, not a fresh
    /// digest over the pair: an impostor's key changes its own half but can
    /// never perturb the half belonging to the honest key, which is what keeps
    /// the forgery a fixed-target second preimage instead of a birthday search.
    #[test]
    fn pairing_code_is_the_two_key_fingerprints_verbatim() {
        let a = Identity::generate();
        let b = Identity::generate();
        let code = pairing_code(&a.public_key(), &b.public_key()).unwrap();
        let fp_a = key_fingerprint(&a.public_key());
        let fp_b = key_fingerprint(&b.public_key());
        assert!(code == format!("{fp_a} {fp_b}") || code == format!("{fp_b} {fp_a}"));

        // Swapping in a third key changes the code — the value really does
        // bind the specific pair.
        let c = Identity::generate();
        assert_ne!(
            code,
            pairing_code(&a.public_key(), &c.public_key()).unwrap()
        );
    }

    /// One key in both slots would render two identical halves — a comparison
    /// that always "matches" while checking nothing — so it is an error, not a
    /// code. The one way such a pair arises in practice is a peer echoing this
    /// device's own card back.
    #[test]
    fn pairing_code_refuses_a_single_key_in_both_slots() {
        let key = Identity::generate().public_key();
        assert!(pairing_code(&key, &key).is_err());
    }

    /// A card is usable from the start of its window up to its end and dead
    /// the second after, and the whole judgement comes from the caller's
    /// clock rather than the card.
    #[test]
    fn card_validity_is_bounded_by_its_window() {
        let not_before = 1_700_000_000;
        let card = Identity::generate()
            .card_valid_from("desktop", "a7B2c3D4", not_before)
            .unwrap();
        let not_after = not_before + CARD_TTL_SECS;
        assert_eq!(card.not_before(), not_before);
        assert_eq!(card.not_after(), not_after);

        assert!(card.is_valid_at(not_before));
        assert!(card.is_valid_at(not_after - 1));
        assert!(!card.is_valid_at(not_after));
        assert_eq!(card.remaining_secs_at(not_after - 90), 90);
        assert_eq!(card.remaining_secs_at(not_after), 0);
    }

    /// A reader whose clock is far in the past never reaches a card's
    /// `not_after`, so the end check alone would accept every card ever
    /// issued — including one that lapsed years ago. The signed start closes
    /// that: a card is not valid before its window opens, and the state is
    /// reported as "not yet valid" rather than "expired".
    #[test]
    fn cards_are_not_valid_before_their_window_on_a_slow_clock() {
        let not_before = 1_700_000_000;
        let card = Identity::generate()
            .card_valid_from("desktop", "a7B2c3D4", not_before)
            .unwrap();
        let years_ago = not_before - 3 * 365 * 24 * 60 * 60;
        assert!(!card.is_valid_at(years_ago));
        assert!(card.is_not_yet_valid_at(years_ago));
        assert_eq!(card.remaining_secs_at(years_ago), 0);

        // The skew grace admits a slightly fast issuer, and no more.
        assert!(card.is_valid_at(not_before - CLOCK_SKEW_GRACE_SECS));
        assert!(!card.is_not_yet_valid_at(not_before - CLOCK_SKEW_GRACE_SECS));
        assert!(!card.is_valid_at(not_before - CLOCK_SKEW_GRACE_SECS - 1));
        assert!(card.is_not_yet_valid_at(not_before - CLOCK_SKEW_GRACE_SECS - 1));
        // A lapsed card is expired, not "not yet valid".
        assert!(!card.is_not_yet_valid_at(not_before + CARD_TTL_SECS));
    }

    /// An aged-out card must still parse — config load runs through the same
    /// path and cannot be allowed to fail on stale trust.
    #[test]
    fn expired_cards_still_parse_but_are_not_valid() {
        let issued_at = 1_700_000_000;
        let card = Identity::generate()
            .card_valid_from("laptop", "a7B2c3D4", issued_at)
            .unwrap();
        let parsed = IdentityCard::parse(&card.encode()).unwrap();
        assert_eq!(parsed.name(), "laptop_a7B2c3D4");
        assert!(!parsed.is_valid_at(issued_at + CARD_TTL_SECS + 1));
    }

    /// A peer whose clock is far ahead cannot mint a card that outlives the
    /// policy, even though the payload's own lifetime check passes.
    #[test]
    fn future_dated_cards_are_not_valid() {
        let now = 1_700_000_000;
        let card = Identity::generate()
            .card_valid_from("desktop", "a7B2c3D4", now + 10 * CARD_TTL_SECS)
            .unwrap();
        assert!(IdentityCard::parse(&card.encode()).is_ok());
        assert!(!card.is_valid_at(now));
        assert!(card.is_valid_at(now + 10 * CARD_TTL_SECS));
    }

    /// Hand-built cards that disagree with the format's window rules are
    /// rejected outright, so a peer cannot self-assert unbounded trust or a
    /// window that reads differently from its envelope.
    #[test]
    fn cards_with_dishonest_windows_are_rejected() {
        let keys = Keys::generate();
        let start = 1_700_000_000;
        let mint = |not_before: u64, not_after: u64, created_at: u64, tag_expires_at: u64| {
            let content = serde_json::to_string(&CardContent {
                version: IDENTITY_CARD_VERSION,
                name: "desktop_a7B2c3D4".to_string(),
                not_before,
                not_after,
            })
            .unwrap();
            EventBuilder::new(Kind::from_u16(IDENTITY_CARD_KIND), content)
                .tags([
                    Tag::identifier(IDENTITY_CARD_DTAG),
                    Tag::expiration(Timestamp::from_secs(tag_expires_at)),
                ])
                .custom_created_at(Timestamp::from_secs(created_at))
                .sign_with_keys(&keys)
                .unwrap()
                .as_json()
        };

        let end = start + CARD_TTL_SECS;
        assert!(IdentityCard::parse(&mint(start, end, start, end)).is_ok());
        // Longer than policy allows.
        assert!(IdentityCard::parse(&mint(start, end + 1, start, end + 1)).is_err());
        // Ends when it starts, or before.
        assert!(IdentityCard::parse(&mint(start, start, start, start)).is_err());
        assert!(IdentityCard::parse(&mint(start, start - 1, start, start - 1)).is_err());
        // Body window and event time disagree: a backdated envelope must not
        // let a card claim an earlier start than it was signed for.
        assert!(IdentityCard::parse(&mint(start, end, start - 60, end)).is_err());
        assert!(IdentityCard::parse(&mint(start, end, start + 60, end)).is_err());
        // Body and NIP-40 tag disagree.
        assert!(IdentityCard::parse(&mint(start, end, start, end - 60)).is_err());
    }

    /// The window is signed material, not an annotation a holder can edit.
    #[test]
    fn extending_a_card_window_breaks_its_signature() {
        let card = Identity::generate()
            .card_valid_from("desktop", "a7B2c3D4", 1_700_000_000)
            .unwrap();
        let stretched = card.encode().replace(
            &(1_700_000_000u64 + CARD_TTL_SECS).to_string(),
            &(1_700_000_000u64 + 10 * CARD_TTL_SECS).to_string(),
        );
        assert!(IdentityCard::parse(&stretched).is_err());
    }

    #[test]
    fn card_tampering_is_rejected() {
        let card = Identity::generate()
            .card("desktop", "a7B2c3D4")
            .unwrap()
            .encode();
        assert!(IdentityCard::parse(&card.replace("desktop", "laptop")).is_err());
    }

    #[test]
    fn authentication_signatures_are_identity_bound() {
        let a = Identity::generate();
        let b = Identity::generate();
        let transcript = b"client|server|nonce-a|nonce-b";
        let signature = a.sign_auth(transcript);
        verify_auth_signature(a.public_key(), transcript, &signature).unwrap();
        assert!(verify_auth_signature(b.public_key(), transcript, &signature).is_err());
        assert!(verify_auth_signature(a.public_key(), b"other", &signature).is_err());
    }
}
