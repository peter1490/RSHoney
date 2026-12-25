//! The token-kind abstraction and the generic template kind.
//!
//! A kind is made of one or more *carriers*. Each carrier is a domain (a text format, or an
//! integer range for binary material) holding its own sealed envelope, so every carrier is
//! recognisable on its own: the secret half of an access-key pair, the salt of a password
//! hash, the password inside a connection string. The kind then *assembles* the carriers
//! into the planted string.

use std::fmt;

use num_bigint::BigUint;

use crate::envelope::{Tier, week_start};
use crate::error::{HoneytokenError, Result};
use crate::format::SecretFormat;
use crate::keys::{DerivedKeys, expand};
use crate::types::{ExactValue, KindClass, Placement, Transformation};

/// Value space of a carrier.
#[derive(Clone, Debug)]
pub enum CarrierDomain {
    /// Text rendered and parsed by a format; found in streams by the generic scanner.
    Text(SecretFormat),
    /// An integer in `[0, size)`, embedded in binary material by the kind and found only by
    /// the kind's own extractor.
    Integer(BigUint),
}

impl CarrierDomain {
    /// Number of values.
    pub fn size(&self) -> &BigUint {
        match self {
            CarrierDomain::Text(f) => f.size(),
            CarrierDomain::Integer(n) => n,
        }
    }

    /// `floor(log2 size)`.
    pub fn capacity_bits(&self) -> u32 {
        u32::try_from(self.size().bits().saturating_sub(1)).unwrap_or(u32::MAX)
    }

    /// The text format, if any.
    pub fn format(&self) -> Option<&SecretFormat> {
        match self {
            CarrierDomain::Text(f) => Some(f),
            CarrierDomain::Integer(_) => None,
        }
    }
}

/// One envelope-bearing component of a kind.
#[derive(Clone, Debug)]
pub struct Carrier {
    /// Role name, unique within the kind; part of the MAC domain.
    pub role: String,
    /// Value space.
    pub domain: CarrierDomain,
    /// Force a tier instead of the largest that fits.
    pub tier: Option<Tier>,
    /// Whether the generic free-text scanner looks for this carrier (text carriers only).
    /// `false` for carriers only meaningful inside a structure the kind's own extractor
    /// parses (a crypt salt between `$` signs): short generic formats would otherwise make
    /// almost every word a candidate.
    pub free_text: bool,
}

/// A carrier after sealing, handed to [`TokenKind::assemble`].
#[derive(Clone, Debug)]
pub struct SealedPart {
    /// Role.
    pub role: String,
    /// Sealed value in `[0, size)`.
    pub value: BigUint,
    /// Rendering, for text carriers.
    pub text: Option<String>,
}

/// What [`TokenKind::assemble`] produces.
#[derive(Clone, Debug)]
pub struct Assembled {
    /// The string to plant.
    pub value: String,
    /// Further strings worth exact matching (e.g. an unsalted hash).
    pub extra_exact: Vec<ExactValue>,
}

/// A carrier value found by a kind's own extractor in a byte layer.
#[derive(Clone, Debug)]
pub struct Extracted {
    /// Index of the carrier in [`TokenKind::carriers`].
    pub carrier: usize,
    /// Candidate value (verified by the scanner).
    pub value: BigUint,
    /// Start of the region in the layer.
    pub start: usize,
    /// End (exclusive) of the region in the layer.
    pub end: usize,
    /// Encodings peeled by the extractor.
    pub transformations: Vec<Transformation>,
}

/// Inputs available while assembling a token. Everything derived here is deterministic in
/// (key, kind, placement, discriminator).
pub struct AssembleContext<'a> {
    pub(crate) kind_id: &'a str,
    pub(crate) parts: &'a [SealedPart],
    pub(crate) keys: &'a DerivedKeys,
    pub(crate) placement: &'a Placement,
    pub(crate) disc_hash: u64,
}

impl AssembleContext<'_> {
    /// Rendering of the text carrier `role`.
    pub fn text(&self, role: &str) -> Option<&str> {
        self.parts
            .iter()
            .find(|p| p.role == role)
            .and_then(|p| p.text.as_deref())
    }

    /// Sealed value of carrier `role`.
    pub fn value(&self, role: &str) -> Option<&BigUint> {
        self.parts.iter().find(|p| p.role == role).map(|p| &p.value)
    }

    /// All sealed parts, in carrier order.
    pub fn parts(&self) -> &[SealedPart] {
        self.parts
    }

    /// The placement.
    pub fn placement(&self) -> &Placement {
        self.placement
    }

    /// Start of the placement's issue week (Unix seconds).
    pub fn issued_unix(&self) -> u64 {
        week_start(self.placement.issued_week)
    }

    /// `len` deterministic pseudo-random bytes for non-carrier fields, distinct per label,
    /// placement and discriminator.
    pub fn filler(&self, label: &str, len: usize) -> Vec<u8> {
        expand(
            &self.keys.filler,
            &[
                b"filler",
                self.kind_id.as_bytes(),
                &self.placement.id.0.to_be_bytes(),
                &self.placement.issued_week.to_be_bytes(),
                &self.disc_hash.to_be_bytes(),
                label.as_bytes(),
            ],
            len,
        )
    }

    /// `len` deterministic bytes shared by every token of this kind under this key (for
    /// decoy-side secrets such as a JWT signing key).
    pub fn kind_secret(&self, label: &str, len: usize) -> Vec<u8> {
        kind_secret(self.keys, self.kind_id, label, len)
    }
}

pub(crate) fn kind_secret(keys: &DerivedKeys, kind_id: &str, label: &str, len: usize) -> Vec<u8> {
    expand(
        &keys.sign,
        &[b"kind-secret", kind_id.as_bytes(), label.as_bytes()],
        len,
    )
}

/// What the extractors of one window of input may still spend on key derivations, the one
/// costly step among them: the input chooses how many are asked for.
pub struct Allowance<'a> {
    left: u32,
    /// Takes the rounds of one derivation from the budget that all scans share.
    shared: &'a dyn Fn(u64) -> bool,
    made: u64,
    refused: u64,
}

impl<'a> Allowance<'a> {
    pub(crate) fn new(left: u32, shared: &'a dyn Fn(u64) -> bool) -> Self {
        Self {
            left,
            shared,
            made: 0,
            refused: 0,
        }
    }

    /// Takes one key derivation of `rounds` rounds; `false` when the window or the shared
    /// budget is spent, and the key then counts as left unopened.
    pub fn derivation(&mut self, rounds: u64) -> bool {
        if self.left == 0 || !(self.shared)(rounds) {
            self.refused += 1;
            return false;
        }
        self.left -= 1;
        self.made += 1;
        true
    }

    /// Derivations left, derivations made and keys left unopened.
    pub(crate) fn spent(&self) -> (u32, u64, u64) {
        (self.left, self.made, self.refused)
    }
}

impl fmt::Debug for Allowance<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Allowance")
            .field("left", &self.left)
            .field("made", &self.made)
            .field("refused", &self.refused)
            .finish()
    }
}

/// A family of tokens with a fixed format. Implement it to add a kind; register instances
/// with the `Minter`.
///
/// The `id` and every carrier `role` are part of the MAC domain: changing either, or the
/// carrier's format (alphabet, word list, length), makes earlier tokens unverifiable.
/// Version kinds (`session-php-v2`) instead of editing them.
pub trait TokenKind: Send + Sync + fmt::Debug {
    /// Stable identifier.
    fn id(&self) -> &str;
    /// Family.
    fn class(&self) -> KindClass;
    /// Carriers, in a fixed order.
    fn carriers(&self) -> &[Carrier];
    /// Builds the planted string from sealed carriers.
    fn assemble(&self, ctx: &AssembleContext<'_>) -> Result<Assembled>;
    /// Whether the assembled value should be matched ignoring case.
    fn value_case_insensitive(&self) -> bool {
        false
    }
    /// Whether [`TokenKind::extract`] does anything (integer carriers).
    fn has_extractor(&self) -> bool {
        false
    }
    /// Finds integer-carrier candidates in a byte layer. Must be bounded in time and memory
    /// and never panic on hostile input.
    fn extract(&self, _layer: &[u8], _out: &mut Vec<Extracted>) {}
    /// [`TokenKind::extract`] as the scanner calls it, with what is left for costly steps.
    /// A kind that derives keys from what it reads overrides this one and takes each
    /// derivation from `allowance`.
    fn extract_within(
        &self,
        layer: &[u8],
        out: &mut Vec<Extracted>,
        _allowance: &mut Allowance<'_>,
    ) {
        self.extract(layer, out);
    }
    /// The asymmetric key pair the decoy application needs to accept this kind's tokens (an
    /// RS*/ES* JWT signing key), derived from `secret(label, len)` — the per-kind secret of one
    /// platform key. `None` for kinds without one.
    fn decoy_key_pair(
        &self,
        _secret: &dyn Fn(&str, usize) -> Vec<u8>,
    ) -> Option<Result<DecoyKeyPair>> {
        None
    }
}

/// An asymmetric key pair a decoy application is configured with (see
/// [`TokenKind::decoy_key_pair`]). Treat `private_pem` as a secret.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DecoyKeyPair {
    /// JOSE algorithm name (`RS256`, `ES256`…).
    pub algorithm: String,
    /// PKCS#8 private key, PEM.
    pub private_pem: String,
    /// `SubjectPublicKeyInfo`, PEM.
    pub public_pem: String,
    /// Public key as a JWK (RFC 7517), without `kid`.
    pub jwk: serde_json::Value,
}

impl fmt::Debug for DecoyKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecoyKeyPair")
            .field("algorithm", &self.algorithm)
            .field("private_pem", &"<redacted>")
            .field("public_pem", &self.public_pem)
            .finish()
    }
}

/// Validates an identifier (kind id, role): 1..=128 printable ASCII bytes.
pub(crate) fn check_ident(what: &str, s: &str) -> Result<()> {
    let ok = !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| (0x21..=0x7e).contains(&b));
    if ok {
        Ok(())
    } else {
        Err(HoneytokenError::Descriptor(format!(
            "{what} `{}` must be 1..=128 printable ASCII bytes",
            s.escape_debug()
        )))
    }
}

#[derive(Clone, Debug)]
enum Piece {
    Text(String),
    Part(usize),
}

/// The generic kind: text carriers assembled by a render template such as
/// `postgresql://svc:{password}@db01:5432/erp` or `{access_key_id}`.
///
/// Covers passwords, user names, e-mail addresses, session ids, API keys, pre-shared keys,
/// community strings, connection strings, canary DNS names and URLs, and access-key pairs.
#[derive(Clone, Debug)]
pub struct TemplateKind {
    id: String,
    class: KindClass,
    carriers: Vec<Carrier>,
    pieces: Vec<Piece>,
    case_insensitive: bool,
}

impl TemplateKind {
    /// `render` uses `{role}` placeholders (`{{`/`}}` escape braces); `None` renders the
    /// first carrier alone.
    pub fn new(
        id: &str,
        class: KindClass,
        carriers: Vec<Carrier>,
        render: Option<&str>,
    ) -> Result<Self> {
        check_ident("kind id", id)?;
        if carriers.is_empty() || carriers.len() > 8 {
            return Err(HoneytokenError::Descriptor(format!(
                "kind `{id}` needs 1..=8 carriers"
            )));
        }
        for (i, c) in carriers.iter().enumerate() {
            check_ident("role", &c.role)?;
            if carriers.iter().skip(i + 1).any(|o| o.role == c.role) {
                return Err(HoneytokenError::Descriptor(format!(
                    "kind `{id}` repeats role `{}`",
                    c.role
                )));
            }
            if c.domain.format().is_none() {
                return Err(HoneytokenError::Descriptor(format!(
                    "template kind `{id}` accepts text carriers only"
                )));
            }
        }
        let first = carriers.first().map(|c| c.role.clone()).unwrap_or_default();
        let template = render.map_or_else(|| format!("{{{first}}}"), str::to_owned);
        let pieces = parse_render(&template, &carriers)?;
        let case_insensitive = carriers
            .iter()
            .all(|c| c.domain.format().is_some_and(|f| f.case().is_insensitive()));
        Ok(Self {
            id: id.to_owned(),
            class,
            carriers,
            pieces,
            case_insensitive,
        })
    }
}

fn parse_render(template: &str, carriers: &[Carrier]) -> Result<Vec<Piece>> {
    if template.len() > 4096 {
        return Err(HoneytokenError::Descriptor(
            "render template too long".into(),
        ));
    }
    let mut pieces = Vec::new();
    let mut text = String::new();
    let mut chars = template.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '{' if chars.peek() == Some(&'{') => {
                chars.next();
                text.push('{');
            }
            '}' if chars.peek() == Some(&'}') => {
                chars.next();
                text.push('}');
            }
            '{' => {
                let mut name = String::new();
                loop {
                    match chars.next() {
                        Some('}') => break,
                        Some(ch) => name.push(ch),
                        None => {
                            return Err(HoneytokenError::Descriptor(
                                "unterminated placeholder in render template".into(),
                            ));
                        }
                    }
                }
                let idx = carriers
                    .iter()
                    .position(|c| c.role == name)
                    .ok_or_else(|| {
                        HoneytokenError::Descriptor(format!(
                            "render template names unknown role `{name}`"
                        ))
                    })?;
                if !text.is_empty() {
                    pieces.push(Piece::Text(std::mem::take(&mut text)));
                }
                pieces.push(Piece::Part(idx));
            }
            '}' => {
                return Err(HoneytokenError::Descriptor(
                    "unbalanced `}` in render template".into(),
                ));
            }
            other => text.push(other),
        }
    }
    if !text.is_empty() {
        pieces.push(Piece::Text(text));
    }
    Ok(pieces)
}

impl TokenKind for TemplateKind {
    fn id(&self) -> &str {
        &self.id
    }

    fn class(&self) -> KindClass {
        self.class
    }

    fn carriers(&self) -> &[Carrier] {
        &self.carriers
    }

    fn value_case_insensitive(&self) -> bool {
        self.case_insensitive
    }

    fn assemble(&self, ctx: &AssembleContext<'_>) -> Result<Assembled> {
        let mut value = String::new();
        for p in &self.pieces {
            match p {
                Piece::Text(t) => value.push_str(t),
                Piece::Part(i) => {
                    let text = ctx
                        .parts
                        .get(*i)
                        .and_then(|p| p.text.as_deref())
                        .ok_or_else(|| HoneytokenError::Internal("missing carrier text".into()))?;
                    value.push_str(text);
                }
            }
        }
        Ok(Assembled {
            value,
            extra_exact: Vec::new(),
        })
    }
}
