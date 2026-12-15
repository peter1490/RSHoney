//! Annotations: what stages learn about an item, kept beside the event without changing it.
//!
//! Built-in stages have typed slots ([`Annotations::normalised`], [`Annotations::source`]…).
//! Stages attached later put their own types in [`Annotations::ext`] (a typed map), so adding a
//! stage never requires editing this file. Annotations live with the item while it crosses the
//! pipeline; what must outlive it is emitted as a derived record or written into the event.

use std::any::{Any, TypeId};
use std::collections::HashMap;

use rsh_core::SourceClass;
use rsh_enrich::SourceContext;
use rsh_fingerprint::Fingerprint;
use serde::{Deserialize, Serialize};

use crate::records::TokenTripRecord;

/// A marker on an item: something a stage noticed (clock skew, a gap, an invalid encoding…).
/// Flag codes are copied into the stored event under `rshoney.pipeline.flags`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Flag {
    /// Stable code, snake case (`clock_future`, `producer_gap`, `invalid_utf8`…).
    pub code: String,
    /// Stage that raised it.
    pub stage: String,
    /// Optional detail (bounded, never attacker bytes beyond a short excerpt).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// What the ingest stage established.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct IngestInfo {
    /// Producing node.
    pub producer: String,
    /// Producer sequence number (`event.sequence`), if any.
    pub producer_sequence: Option<u64>,
    /// Payload size in bytes.
    pub bytes: usize,
    /// Validation warnings (paths and messages), bounded.
    pub warnings: Vec<String>,
    /// Seconds the event time is ahead of the reference clock (positive) or behind it
    /// (negative), when outside tolerance.
    pub clock_skew_secs: Option<i64>,
}

/// One decoding layer peeled off a value, outermost first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecodeLayer {
    /// `%XX` percent-encoding.
    Percent,
    /// `%uXXXX` (non-standard, IIS) percent-encoding.
    PercentUnicode,
    /// `+` as space (query strings).
    PlusAsSpace,
    /// HTML character references (`&#46;`, `&#x2e;`, `&amp;`…).
    HtmlEntity,
    /// Backslashes turned into slashes (paths).
    Backslash,
    /// Bytes that were not UTF-8, re-read as Windows-1252/Latin-1.
    Latin1Repair,
}

/// Something notable about a value or its decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NormFlag {
    /// `..` segments that climb above the root.
    Traversal,
    /// `.` or `..` segments.
    DotSegments,
    /// Encoded more than once (`%252e`).
    DoubleEncoding,
    /// The decoding depth cap was reached with layers left.
    DepthExceeded,
    /// A NUL byte after decoding.
    NullByte,
    /// Over-long UTF-8 forms (`%c0%ae`).
    OverlongUtf8,
    /// Invalid UTF-8 after decoding (replaced or repaired).
    InvalidUtf8,
    /// Repaired as Latin-1.
    Latin1Repaired,
    /// Control characters.
    ControlChars,
    /// Backslashes in a path.
    Backslash,
    /// Empty path segments (`//`).
    EmptySegments,
    /// Non-ASCII characters.
    NonAscii,
    /// The value was cut at the size limit before normalising.
    Truncated,
    /// Already-replaced characters (U+FFFD) in the input: the producer met invalid bytes.
    ReplacementChars,
    /// Shell metacharacters (`;`, `|`, `&`, `` ` ``, `$(`…).
    ShellMetachar,
    /// Command substitution (`` `…` `` or `$(…)`).
    CommandSubstitution,
    /// Redirection (`>`, `<`).
    Redirection,
    /// Pipe between commands.
    Pipe,
    /// An unterminated quote.
    UnbalancedQuote,
    /// A long base64-looking argument.
    Base64Blob,
    /// A header repeated in the request.
    RepeatedHeader,
    /// Whitespace folded or trimmed in a header value.
    WhitespaceFolded,
}

/// Where a normalised value came from: the field path in the event and, for lists, the index.
/// The raw value is never modified, so this reference is enough to get back to the input.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldRef {
    /// Dotted path of the source field (`url.original`, `rshoney.http.request_headers`).
    pub path: String,
    /// Position in a list field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index: Option<u32>,
}

/// A canonical form of one field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalisedField {
    /// Source field.
    pub source: FieldRef,
    /// Canonical value (decoded, canonicalised).
    pub value: String,
    /// Layers peeled, outermost first.
    pub layers: Vec<DecodeLayer>,
    /// Flags, sorted.
    pub flags: Vec<NormFlag>,
    /// Length of the raw value in bytes.
    pub raw_len: usize,
}

impl NormalisedField {
    /// Whether `flag` is set.
    pub fn has(&self, flag: NormFlag) -> bool {
        self.flags.contains(&flag)
    }
}

/// A request header in canonical form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalisedHeader {
    /// Position in `rshoney.http.request_headers`.
    pub index: u32,
    /// Lower-case, trimmed name.
    pub name: String,
    /// Value with surrounding whitespace trimmed and inner runs collapsed to one space.
    pub value: String,
    /// Flags.
    pub flags: Vec<NormFlag>,
}

/// One product token of a user agent (`Mozilla/5.0`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProductToken {
    /// Product name.
    pub name: String,
    /// Version, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// A tokenised user agent.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserAgentTokens {
    /// Product tokens, in order.
    pub products: Vec<ProductToken>,
    /// Parenthesised comments, split on `;`, trimmed.
    pub comments: Vec<String>,
    /// Token limit reached.
    pub truncated: bool,
}

/// A tokenised command line.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandTokens {
    /// Source field.
    pub source: FieldRef,
    /// Words after quote removal, split on operators.
    pub argv: Vec<String>,
    /// Operators in order (`;`, `|`, `&&`, `||`, `>`, `>>`, `<`, `&`).
    pub operators: Vec<String>,
    /// Flags.
    pub flags: Vec<NormFlag>,
    /// Token limit reached.
    pub truncated: bool,
}

/// Everything the normalise stage produced.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalisedForms {
    /// Canonical forms of text fields (paths, queries, arguments…).
    pub fields: Vec<NormalisedField>,
    /// Canonical request headers.
    pub headers: Vec<NormalisedHeader>,
    /// Tokenised user agent.
    pub user_agent: Option<UserAgentTokens>,
    /// Tokenised command lines.
    pub commands: Vec<CommandTokens>,
}

impl NormalisedForms {
    /// The first normalised value of `path`.
    pub fn field(&self, path: &str) -> Option<&NormalisedField> {
        self.fields.iter().find(|f| f.source.path == path)
    }

    /// The canonical header values named `name` (lower case).
    pub fn header<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a NormalisedHeader> {
        self.headers.iter().filter(move |h| h.name == name)
    }

    /// What is copied into the stored event (`rshoney.pipeline.normalised`): fields that were
    /// decoded or flagged, flagged headers, the user-agent tokens and the command tokens.
    pub fn stored_view(&self) -> StoredNormalised<'_> {
        StoredNormalised {
            fields: self
                .fields
                .iter()
                .filter(|f| !f.layers.is_empty() || !f.flags.is_empty())
                .collect(),
            headers: self
                .headers
                .iter()
                .filter(|h| !h.flags.is_empty())
                .collect(),
            user_agent: self.user_agent.as_ref(),
            commands: self.commands.iter().collect(),
        }
    }
}

/// See [`NormalisedForms::stored_view`].
#[derive(Debug, Serialize)]
pub struct StoredNormalised<'a> {
    /// Decoded or flagged fields.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<&'a NormalisedField>,
    /// Flagged headers.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<&'a NormalisedHeader>,
    /// User-agent tokens.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<&'a UserAgentTokens>,
    /// Command tokens.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub commands: Vec<&'a CommandTokens>,
}

/// What the enrich stage learnt about the source address.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SourceAnnotation {
    /// Fast-path context (local data and caches).
    pub context: SourceContext,
    /// Source class established from local evidence, when one applies (docs/06 §4.4).
    pub class: Option<SourceClass>,
    /// Name of the known scanner (list, reverse-DNS rule or user-agent rule).
    pub known_scanner: Option<String>,
    /// Default handling collapses this class in views.
    pub collapsed: bool,
    /// A full-path lookup was queued for this event.
    pub full_requested: bool,
}

/// What the credentials stage recorded.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialAnnotation {
    /// Credential record identifier (rsh-credintel).
    pub record_id: String,
    /// Keyed hash of the secret, hexadecimal, with its pepper id.
    pub secret_hash: Option<String>,
    /// Keys of the finding records raised by this attempt.
    pub findings: Vec<String>,
    /// A honey credential matched (fully).
    pub honey_used: bool,
    /// Directory match class, when the user name matched something.
    pub directory_class: Option<String>,
}

/// What the sessionise stage established.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionAnnotation {
    /// Session identifier.
    pub session_id: String,
    /// Position of the event in the session as seen by the pipeline, from 0.
    pub position: u64,
    /// The event arrived after the session was closed.
    pub late: bool,
    /// The event is older than one already seen in the session.
    pub out_of_order: bool,
    /// This event opened the session.
    pub opened: bool,
}

/// What the visits stage established.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VisitAnnotation {
    /// Visit identifier.
    pub visit_id: String,
}

/// A typed map for annotations of stages that are not built in.
#[derive(Default)]
pub struct Extensions(HashMap<TypeId, Box<dyn Any + Send + Sync>>);

impl std::fmt::Debug for Extensions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Extensions")
            .field("len", &self.0.len())
            .finish()
    }
}

impl Extensions {
    /// Stores `value`, returning the previous value of that type.
    pub fn insert<T: Any + Send + Sync>(&mut self, value: T) -> Option<T> {
        self.0
            .insert(TypeId::of::<T>(), Box::new(value))
            .and_then(|old| old.downcast::<T>().ok().map(|b| *b))
    }

    /// The value of type `T`.
    pub fn get<T: Any + Send + Sync>(&self) -> Option<&T> {
        self.0
            .get(&TypeId::of::<T>())
            .and_then(|b| b.downcast_ref::<T>())
    }

    /// The value of type `T`, mutably.
    pub fn get_mut<T: Any + Send + Sync>(&mut self) -> Option<&mut T> {
        self.0
            .get_mut(&TypeId::of::<T>())
            .and_then(|b| b.downcast_mut::<T>())
    }

    /// Removes the value of type `T`.
    pub fn remove<T: Any + Send + Sync>(&mut self) -> Option<T> {
        self.0
            .remove(&TypeId::of::<T>())
            .and_then(|b| b.downcast::<T>().ok().map(|b| *b))
    }

    /// Number of values.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// All annotations of an item.
#[derive(Debug, Default)]
pub struct Annotations {
    /// Flags raised by any stage.
    pub flags: Vec<Flag>,
    /// Ingest.
    pub ingest: Option<IngestInfo>,
    /// Normalise.
    pub normalised: Option<NormalisedForms>,
    /// Enrich: source context.
    pub source: Option<SourceAnnotation>,
    /// Enrich: client fingerprints computed from captured material.
    pub fingerprints: Vec<Fingerprint>,
    /// Enrich: honeytokens recognised in the event.
    pub token_trips: Vec<TokenTripRecord>,
    /// Credentials.
    pub credential: Option<CredentialAnnotation>,
    /// Sessionise.
    pub session: Option<SessionAnnotation>,
    /// Visits.
    pub visit: Option<VisitAnnotation>,
    /// Stages that skipped this item after an error (`stage: reason`).
    pub skipped: Vec<String>,
    /// Annotations of other stages, by type.
    pub ext: Extensions,
}

impl Annotations {
    /// Adds a flag.
    pub fn flag(&mut self, stage: &str, code: &str, detail: Option<String>) {
        if self.flags.len() < MAX_FLAGS {
            self.flags.push(Flag {
                code: code.to_owned(),
                stage: stage.to_owned(),
                detail,
            });
        }
    }

    /// Whether a flag with `code` is set.
    pub fn has_flag(&self, code: &str) -> bool {
        self.flags.iter().any(|f| f.code == code)
    }
}

/// Most flags kept on one item.
pub const MAX_FLAGS: usize = 64;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extensions_are_typed() {
        #[derive(Debug, PartialEq)]
        struct A(u8);
        let mut e = Extensions::default();
        assert!(e.insert(A(1)).is_none());
        assert_eq!(e.insert(A(2)), Some(A(1)));
        assert_eq!(e.get::<A>(), Some(&A(2)));
        e.get_mut::<A>().unwrap().0 = 3;
        assert_eq!(e.remove::<A>(), Some(A(3)));
        assert!(e.is_empty());
    }
}
