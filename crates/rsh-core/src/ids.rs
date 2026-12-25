//! Typed, prefixed, time-sortable identifiers.
//!
//! An identifier is a UUIDv7 written as `<prefix>_<26 characters>`: the prefix names the kind of
//! object (`dcy_` for a decoy, `ses_` for a session…), the suffix is the 128-bit UUID in
//! lower-case Crockford base32, most significant bits first (the TypeID layout). Because a UUIDv7
//! starts with its creation time and the alphabet is in ASCII order, sorting the strings sorts
//! the objects by creation time: to the millisecond by the UUID's own time field, and inside a
//! millisecond by the clock's fraction of it, written where RFC 9562 (§6.2, method 3) allows it,
//! in the twelve bits after the version (a step of about 244 ns). Identifiers made in the same
//! step are in random order; an [`IdGenerator`] orders even those, and a clock that steps back.
//!
//! Parsing is strict: wrong prefix, wrong length, upper case, a character outside the alphabet, a
//! value above 128 bits, or a UUID that is not version 7 / RFC 4122 variant are all rejected.
//! There is exactly one textual form per identifier, so a round trip is exact.
//!
//! Identifiers are generated from [`rsh_base::Env`], never from the system clock directly.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::marker::PhantomData;
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rsh_base::{Env, random_array};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;

/// Crockford base32 alphabet, lower case (no `i`, `l`, `o`, `u`). ASCII-ordered.
const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
/// Length of the encoded suffix.
pub const SUFFIX_LEN: usize = 26;

/// Why a string is not a valid identifier.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IdError {
    /// The prefix is not the one expected for this kind.
    #[error("expected prefix `{expected}_`, found `{found}`")]
    WrongPrefix {
        expected: &'static str,
        found: String,
    },
    /// No `_` separator between prefix and suffix.
    #[error("missing `_` separator")]
    MissingSeparator,
    /// The prefix is not one of the known kinds.
    #[error("unknown identifier prefix `{0}`")]
    UnknownPrefix(String),
    /// The suffix does not have 26 characters.
    #[error("suffix must have {SUFFIX_LEN} characters, found {0}")]
    BadLength(usize),
    /// The suffix holds a character outside the lower-case Crockford alphabet.
    #[error("invalid character {0:?} in suffix")]
    BadChar(char),
    /// The suffix encodes more than 128 bits (first character above `7`).
    #[error("suffix encodes a value above 128 bits")]
    Overflow,
    /// The UUID is not a version-7, RFC 4122 variant UUID.
    #[error("not a UUIDv7 (version {version})")]
    NotV7 { version: usize },
}

/// A kind of identified object. Implemented by the marker types in [`kind`].
pub trait IdKind: 'static {
    /// The prefix, without the trailing `_`.
    const PREFIX: &'static str;
    /// Human-readable kind name, used in schema names and messages.
    const NAME: &'static str;
}

/// Marker types, one per identified object kind.
pub mod kind {
    macro_rules! kinds {
        ($($(#[$m:meta])* $name:ident => $prefix:literal),+ $(,)?) => {
            $(
                $(#[$m])*
                #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
                pub enum $name {}
                impl super::IdKind for $name {
                    const PREFIX: &'static str = $prefix;
                    const NAME: &'static str = stringify!($name);
                }
            )+
        };
    }

    kinds! {
        /// A decoy: a persona plus profiles, reachable on addresses.
        Decoy => "dcy",
        /// A persona: the fictional identity of a host.
        Persona => "prs",
        /// An edge sensor.
        Sensor => "sns",
        /// A session: one attacker visit to one decoy.
        Session => "ses",
        /// A transaction: one decoded exchange inside a session.
        Transaction => "txn",
        /// An actor: a cluster of sources.
        Actor => "act",
        /// A campaign: activity grouped in time around an exploit or payload family.
        Campaign => "cmp",
        /// An artifact: a file captured or fetched.
        Artifact => "art",
        /// A honeytoken.
        Honeytoken => "tok",
        /// An alert.
        Alert => "alr",
        /// A case.
        Case => "cas",
    }
}

/// A typed identifier. See the [module documentation](self).
pub struct Id<K: IdKind> {
    value: u128,
    _kind: PhantomData<fn() -> K>,
}

/// Identifier of a decoy (`dcy_`).
pub type DecoyId = Id<kind::Decoy>;
/// Identifier of a persona (`prs_`).
pub type PersonaId = Id<kind::Persona>;
/// Identifier of a sensor (`sns_`).
pub type SensorId = Id<kind::Sensor>;
/// Identifier of a session (`ses_`).
pub type SessionId = Id<kind::Session>;
/// Identifier of a transaction (`txn_`).
pub type TransactionId = Id<kind::Transaction>;
/// Identifier of an actor (`act_`).
pub type ActorId = Id<kind::Actor>;
/// Identifier of a campaign (`cmp_`).
pub type CampaignId = Id<kind::Campaign>;
/// Identifier of an artifact (`art_`).
pub type ArtifactId = Id<kind::Artifact>;
/// Identifier of a honeytoken (`tok_`).
pub type HoneytokenId = Id<kind::Honeytoken>;
/// Identifier of an alert (`alr_`).
pub type AlertId = Id<kind::Alert>;
/// Identifier of a case (`cas_`).
pub type CaseId = Id<kind::Case>;

impl<K: IdKind> Id<K> {
    /// A new identifier stamped with `env`'s wall clock (the fraction of the millisecond
    /// included, see the module) and filled with `env`'s randomness.
    pub fn generate(env: &dyn Env) -> Self {
        let (millis, fraction) = env_instant(env);
        let random: [u8; 10] = random_array(env);
        let uuid = uuid::Builder::from_unix_timestamp_millis(millis, &random).into_uuid();
        let value = uuid.as_u128() & !(RAND_A_MAX << RAND_A_SHIFT);
        Self::from_value(value | (u128::from(fraction) << RAND_A_SHIFT))
    }

    /// A new identifier from `generator`: ordered after every identifier the generator issued
    /// before, even within one millisecond or when the clock steps back. See [`IdGenerator`].
    pub fn generate_with(generator: &IdGenerator, env: &dyn Env) -> Self {
        generator.generate(env)
    }

    /// Wraps an existing UUID, which must be a version-7 RFC 4122 UUID.
    pub fn from_uuid(uuid: Uuid) -> Result<Self, IdError> {
        check_v7(uuid.as_u128())?;
        Ok(Self::from_value(uuid.as_u128()))
    }

    const fn from_value(value: u128) -> Self {
        Self {
            value,
            _kind: PhantomData,
        }
    }

    /// The underlying UUID (for relational stores with a native UUID type).
    pub fn uuid(&self) -> Uuid {
        Uuid::from_u128(self.value)
    }

    /// Creation time encoded in the identifier, in milliseconds since the Unix epoch.
    pub fn timestamp_millis(&self) -> u64 {
        // The top 48 bits of a UUIDv7.
        u64::try_from(self.value >> 80).unwrap_or(u64::MAX)
    }

    /// Creation time encoded in the identifier.
    pub fn created_at(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_millis(self.timestamp_millis())
    }

    /// The prefix of this kind, without `_`.
    pub fn prefix(&self) -> &'static str {
        K::PREFIX
    }

    /// Reinterprets the identifier as another kind. Use only when converting between
    /// representations of the same object.
    pub fn cast<L: IdKind>(self) -> Id<L> {
        Id::from_value(self.value)
    }
}

/// Mask of the 48-bit millisecond timestamp of a UUIDv7.
const MILLIS_MASK: u64 = 0xFFFF_FFFF_FFFF;
/// Mask of the 74 random bits of a UUIDv7 (12 of `rand_a`, 62 of `rand_b`).
const RANDOM_MASK: u128 = (1u128 << 74) - 1;

/// Milliseconds since the Unix epoch of `env`'s wall clock, in the 48 bits a UUIDv7 holds.
fn env_millis(env: &dyn Env) -> u64 {
    env_instant(env).0
}

/// The wall clock as milliseconds since the Unix epoch and the fraction of the millisecond
/// in 4096ths.
fn env_instant(env: &dyn Env) -> (u64, u16) {
    let since = env.now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let millis = u64::try_from(since.as_millis()).unwrap_or(u64::MAX) & MILLIS_MASK;
    let nanos = since.subsec_nanos() % 1_000_000;
    // Below 4096: `nanos` is below a million.
    let fraction = u64::from(nanos) * 4_096 / 1_000_000;
    (millis, u16::try_from(fraction).unwrap_or(0))
}

/// Where a UUIDv7 holds the twelve bits after its version.
const RAND_A_SHIFT: u32 = 64;
const RAND_A_MAX: u128 = 0xFFF;

/// Assembles a UUIDv7 from its timestamp and 74 random bits.
fn v7_from_parts(millis: u64, random74: u128) -> u128 {
    let random = random74 & RANDOM_MASK;
    let rand_a = (random >> 62) & 0xFFF;
    let rand_b = random & ((1u128 << 62) - 1);
    (u128::from(millis & MILLIS_MASK) << 80)
        | (0x7u128 << 76)
        | (rand_a << 64)
        | (0b10u128 << 62)
        | rand_b
}

#[derive(Debug, Default)]
struct GeneratorState {
    /// Timestamp of the last identifier issued.
    millis: u64,
    /// Its 74 random bits.
    random: u128,
    /// Whether anything was issued yet.
    started: bool,
}

/// Issues identifiers that are strictly ordered, including several within one millisecond
/// (RFC 9562 §6.2, method 2: monotonic random).
///
/// The first identifier of a new millisecond gets fresh randomness from [`Env`]. Each later one
/// in the same millisecond (or after the clock stepped back) keeps the last timestamp and adds
/// a random increment of 1 to 2³² to the 74 random bits, so the sequence stays ordered and the
/// next value is not guessable from the previous one. When the random bits would overflow, the
/// timestamp moves one millisecond ahead of the clock (bounded drift, never a duplicate).
///
/// One generator orders the identifiers it issues, across every kind. Share it (it is `Sync`)
/// between the tasks whose identifiers must sort in issue order; identifiers from different
/// generators are ordered only to the millisecond. Plain [`Id::generate`] does not use a
/// generator and keeps a random order within a millisecond.
#[derive(Debug, Default)]
pub struct IdGenerator {
    state: parking_lot::Mutex<GeneratorState>,
}

impl IdGenerator {
    /// A generator that has issued nothing yet.
    pub const fn new() -> Self {
        Self {
            state: parking_lot::Mutex::new(GeneratorState {
                millis: 0,
                random: 0,
                started: false,
            }),
        }
    }

    /// The next identifier: later than every identifier this generator issued before.
    pub fn generate<K: IdKind>(&self, env: &dyn Env) -> Id<K> {
        let now = env_millis(env);
        let mut s = self.state.lock();
        if !s.started || now > s.millis {
            let bytes: [u8; 10] = random_array(env);
            let mut random: u128 = 0;
            for b in bytes {
                random = (random << 8) | u128::from(b);
            }
            // 80 random bits drawn, 74 kept; clear the top bit so a burst in this millisecond
            // has 2^73 values of headroom before it must borrow the next millisecond.
            s.random = random & (RANDOM_MASK >> 1);
            s.millis = now;
            s.started = true;
        } else {
            let step: [u8; 4] = random_array(env);
            let increment = u128::from(u32::from_be_bytes(step)) + 1;
            match s
                .random
                .checked_add(increment)
                .filter(|r| *r <= RANDOM_MASK)
            {
                Some(r) => s.random = r,
                None => {
                    // Exhausted this millisecond: borrow the next one (saturating at the
                    // largest timestamp a UUIDv7 can hold, where order can no longer advance).
                    s.millis = (s.millis + 1).min(MILLIS_MASK);
                    s.random = 0;
                }
            }
        }
        Id::from_value(v7_from_parts(s.millis, s.random))
    }
}

fn check_v7(value: u128) -> Result<(), IdError> {
    let version = usize::try_from((value >> 76) & 0xF).unwrap_or(0);
    let variant = (value >> 62) & 0b11;
    if version != 7 || variant != 0b10 {
        return Err(IdError::NotV7 { version });
    }
    Ok(())
}

/// Encodes 128 bits as 26 Crockford base32 characters.
fn encode(value: u128, out: &mut String) {
    // First character carries the top 3 bits; the 25 others carry 5 bits each.
    let first = usize::try_from((value >> 125) & 0x7).unwrap_or(0);
    out.push(char::from(ALPHABET[first]));
    for i in 1..SUFFIX_LEN {
        let shift = 125 - 5 * i;
        let idx = usize::try_from((value >> shift) & 0x1F).unwrap_or(0);
        out.push(char::from(ALPHABET[idx]));
    }
}

fn decode_char(c: u8) -> Option<u8> {
    ALPHABET
        .iter()
        .position(|&a| a == c)
        .and_then(|p| u8::try_from(p).ok())
}

/// Decodes a 26-character suffix.
fn decode(suffix: &str) -> Result<u128, IdError> {
    let bytes = suffix.as_bytes();
    if bytes.len() != SUFFIX_LEN {
        return Err(IdError::BadLength(suffix.chars().count()));
    }
    let mut value: u128 = 0;
    for (i, &b) in bytes.iter().enumerate() {
        let Some(d) = decode_char(b) else {
            let c = suffix[i..].chars().next().unwrap_or('?');
            return Err(IdError::BadChar(c));
        };
        if i == 0 {
            if d > 7 {
                return Err(IdError::Overflow);
            }
            value = u128::from(d);
        } else {
            value = (value << 5) | u128::from(d);
        }
    }
    Ok(value)
}

/// Splits `prefix_suffix` at the last `_`.
fn split(s: &str) -> Result<(&str, &str), IdError> {
    s.rsplit_once('_').ok_or(IdError::MissingSeparator)
}

impl<K: IdKind> FromStr for Id<K> {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (prefix, suffix) = split(s)?;
        if prefix != K::PREFIX {
            return Err(IdError::WrongPrefix {
                expected: K::PREFIX,
                found: prefix.chars().take(32).collect(),
            });
        }
        let value = decode(suffix)?;
        check_v7(value)?;
        Ok(Self::from_value(value))
    }
}

impl<K: IdKind> fmt::Display for Id<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = String::with_capacity(K::PREFIX.len() + 1 + SUFFIX_LEN);
        s.push_str(K::PREFIX);
        s.push('_');
        encode(self.value, &mut s);
        f.write_str(&s)
    }
}

impl<K: IdKind> fmt::Debug for Id<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl<K: IdKind> Clone for Id<K> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<K: IdKind> Copy for Id<K> {}

impl<K: IdKind> PartialEq for Id<K> {
    fn eq(&self, other: &Self) -> bool {
        self.value == other.value
    }
}

impl<K: IdKind> Eq for Id<K> {}

impl<K: IdKind> Hash for Id<K> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.value.hash(state);
    }
}

impl<K: IdKind> PartialOrd for Id<K> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<K: IdKind> Ord for Id<K> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.value.cmp(&other.value)
    }
}

impl<K: IdKind> Serialize for Id<K> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de, K: IdKind> Deserialize<'de> for Id<K> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <Cow<'de, str>>::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

impl<K: IdKind> schemars::JsonSchema for Id<K> {
    fn schema_name() -> Cow<'static, str> {
        format!("{}Id", K::NAME).into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": id_pattern(K::PREFIX),
            "description": format!(
                "{} identifier: `{}_` followed by a UUIDv7 in 26 lower-case Crockford base32 characters.",
                K::NAME, K::PREFIX
            ),
        })
    }
}

/// Regular expression matching identifiers with `prefix`.
pub fn id_pattern(prefix: &str) -> String {
    format!("^{prefix}_[0-7][0-9a-hjkmnp-tv-z]{{25}}$")
}

macro_rules! any_id {
    ($($var:ident($kind:ident)),+ $(,)?) => {
        /// An identifier of any kind, dispatched on its prefix.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum AnyId {
            $($var(Id<kind::$kind>),)+
        }

        impl AnyId {
            /// Every known prefix.
            pub const PREFIXES: &'static [&'static str] =
                &[$(<kind::$kind as IdKind>::PREFIX),+];

            /// The prefix of the held identifier.
            pub fn prefix(&self) -> &'static str {
                match self {
                    $(AnyId::$var(_) => <kind::$kind as IdKind>::PREFIX,)+
                }
            }

            /// The underlying UUID.
            pub fn uuid(&self) -> Uuid {
                match self {
                    $(AnyId::$var(id) => id.uuid(),)+
                }
            }
        }

        impl FromStr for AnyId {
            type Err = IdError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                let (prefix, _) = split(s)?;
                $(
                    if prefix == <kind::$kind as IdKind>::PREFIX {
                        return s.parse().map(AnyId::$var);
                    }
                )+
                Err(IdError::UnknownPrefix(prefix.chars().take(32).collect()))
            }
        }

        impl fmt::Display for AnyId {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self {
                    $(AnyId::$var(id) => fmt::Display::fmt(id, f),)+
                }
            }
        }

        $(
            impl From<Id<kind::$kind>> for AnyId {
                fn from(id: Id<kind::$kind>) -> Self {
                    AnyId::$var(id)
                }
            }
        )+
    };
}

any_id! {
    Decoy(Decoy),
    Persona(Persona),
    Sensor(Sensor),
    Session(Session),
    Transaction(Transaction),
    Actor(Actor),
    Campaign(Campaign),
    Artifact(Artifact),
    Honeytoken(Honeytoken),
    Alert(Alert),
    Case(Case),
}

impl Serialize for AnyId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for AnyId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <Cow<'de, str>>::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::TestEnv;

    #[test]
    fn generate_display_parse_round_trip() {
        let env = TestEnv::default();
        let id = DecoyId::generate(&env);
        let s = id.to_string();
        assert!(s.starts_with("dcy_"));
        assert_eq!(s.len(), 4 + SUFFIX_LEN);
        assert_eq!(s.parse::<DecoyId>().unwrap(), id);
        assert_eq!(id.uuid().get_version_num(), 7);
        assert_eq!(id.timestamp_millis(), 1_767_225_600_000);
    }

    #[test]
    fn ids_of_one_millisecond_sort_by_their_fraction() {
        let env = TestEnv::default();
        let mut ids = Vec::new();
        // A microsecond apart: four millisecond boundaries on the way.
        for _ in 0..4_000 {
            ids.push(SessionId::generate(&env));
            env.advance(Duration::from_micros(1));
        }
        assert!(ids.windows(2).all(|w| w[0].to_string() < w[1].to_string()));
        assert!(ids.windows(2).all(|w| w[0].uuid() < w[1].uuid()));
        for id in &ids {
            assert_eq!(id.uuid().get_version_num(), 7);
            assert_eq!(id.to_string().parse::<SessionId>().unwrap(), *id);
        }
        assert_eq!(ids[0].timestamp_millis(), 1_767_225_600_000);
        assert_eq!(ids[3_999].timestamp_millis(), 1_767_225_600_003);
        // The same clock and seed give the same identifier.
        assert_eq!(
            SessionId::generate(&TestEnv::new(5, 9)),
            SessionId::generate(&TestEnv::new(5, 9))
        );
    }

    #[test]
    fn ids_sort_by_creation_time() {
        let env = TestEnv::default();
        let mut ids = Vec::new();
        for _ in 0..50 {
            ids.push(SessionId::generate(&env));
            env.advance(Duration::from_millis(3));
        }
        let mut strings: Vec<String> = ids.iter().map(ToString::to_string).collect();
        let sorted_ids = {
            let mut v = ids.clone();
            v.sort();
            v
        };
        assert_eq!(ids, sorted_ids);
        let before = strings.clone();
        strings.sort();
        assert_eq!(before, strings);
    }

    #[test]
    fn rejects_malformed() {
        let env = TestEnv::default();
        let good = ActorId::generate(&env).to_string();
        let suffix = &good[4..];
        assert!(matches!(
            format!("dcy_{suffix}").parse::<ActorId>(),
            Err(IdError::WrongPrefix { .. })
        ));
        assert_eq!("act".parse::<ActorId>(), Err(IdError::MissingSeparator));
        assert!(matches!(
            "act_0123".parse::<ActorId>(),
            Err(IdError::BadLength(4))
        ));
        assert!(matches!(
            format!("act_{}", suffix.to_uppercase()).parse::<ActorId>(),
            Err(IdError::BadChar(_))
        ));
        assert!(matches!(
            format!("act_8{}", &suffix[1..]).parse::<ActorId>(),
            Err(IdError::Overflow)
        ));
        // A v4 UUID is not accepted.
        let v4 = Uuid::from_u128(0x0190_0000_0000_4000_8000_0000_0000_0001);
        assert!(matches!(
            ActorId::from_uuid(v4),
            Err(IdError::NotV7 { version: 4 })
        ));
        assert!(matches!(
            "act_7Q2…".parse::<ActorId>(),
            Err(IdError::BadLength(_))
        ));
    }

    #[test]
    fn any_id_dispatches_on_prefix() {
        let env = TestEnv::default();
        let tok = HoneytokenId::generate(&env);
        let any: AnyId = tok.to_string().parse().unwrap();
        assert_eq!(any, AnyId::Honeytoken(tok));
        assert_eq!(any.prefix(), "tok");
        assert!(matches!(
            "zzz_01h455vb4pex5vsknk084sn02q".parse::<AnyId>(),
            Err(IdError::UnknownPrefix(_))
        ));
        assert_eq!(AnyId::PREFIXES.len(), 11);
    }

    #[test]
    fn serde_is_a_string() {
        let env = TestEnv::default();
        let id = CaseId::generate(&env);
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, format!("\"{id}\""));
        assert_eq!(serde_json::from_str::<CaseId>(&json).unwrap(), id);
        assert!(serde_json::from_str::<AlertId>(&json).is_err());
    }

    #[test]
    fn pattern_matches_generated() {
        // The schema pattern must accept what we generate; checked without a regex engine by
        // verifying the character classes directly.
        let env = TestEnv::new(4_102_444_800, 9);
        for _ in 0..100 {
            let s = TransactionId::generate(&env).to_string();
            let suffix = &s[4..];
            assert!(suffix.as_bytes()[0] <= b'7');
            assert!(suffix.bytes().all(|b| ALPHABET.contains(&b)));
        }
    }
}
