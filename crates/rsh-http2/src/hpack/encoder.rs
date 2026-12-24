//! Persona-driven HPACK encoder (RFC 7541 §6).
//!
//! Every choice a real encoder makes and a client can observe — table size, size-update
//! signalling, Huffman or raw strings, which representation each field gets, which table a
//! name is referenced from — comes from [`HpackEncoderPolicy`].

use bytes::{BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};

use super::huffman;
use super::table::{DynamicTable, STATIC_LEN, static_exact, static_name};

/// When the encoder emits a dynamic table size update (RFC 7541 §6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SizeUpdatePolicy {
    /// Only when the effective table size changes (required by RFC 7541 §4.2).
    OnChange,
    /// At the start of the first header block of the connection, and on every change.
    FirstBlockAndOnChange,
    /// Never. Non-compliant if the size changes; models encoders that never signal.
    Never,
    /// At the start of the next header block after each `SETTINGS_HEADER_TABLE_SIZE` the
    /// peer sends, changed or not, and at no other time.
    OnPeerSetting,
}

/// Whether a string literal is Huffman-coded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HuffmanPolicy {
    Always,
    Never,
    /// Huffman only when strictly shorter than the raw string.
    Shorter,
    /// Huffman when shorter or of equal length.
    ShorterOrEqual,
}

/// Literal representation (RFC 7541 §6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LiteralKind {
    IncrementalIndexing,
    WithoutIndexing,
    NeverIndexed,
}

/// Which table wins when both hold a match.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TablePreference {
    Static,
    Dynamic,
}

/// Per-field override, matched by exact (byte-wise) field name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldRule {
    /// Field name as it is emitted (after persona casing).
    pub name: String,
    /// Literal representation for this field.
    #[serde(default)]
    pub literal: Option<LiteralKind>,
    /// Huffman policy for this field's strings.
    #[serde(default)]
    pub huffman: Option<HuffmanPolicy>,
    /// Allow a fully indexed representation when a table holds the exact field.
    #[serde(default)]
    pub indexed: Option<bool>,
    /// Whether the name may be referenced from a table: `false` always sends it as a
    /// literal; `true` references a static-table name even when the policy's
    /// `static_name` is false (a server that indexes the names of some fields only).
    #[serde(default)]
    pub name_ref: Option<bool>,
    /// A value shorter than this many bytes is sent never indexed, whatever `literal`
    /// says (nghttp2 does so for a short `cookie`).
    #[serde(default)]
    pub never_indexed_below: Option<u32>,
}

/// HPACK encoder behaviour of a persona.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HpackEncoderPolicy {
    /// Largest dynamic table the encoder uses; further capped by the peer's
    /// `SETTINGS_HEADER_TABLE_SIZE`.
    pub max_table_size: u32,
    pub size_update: SizeUpdatePolicy,
    pub huffman: HuffmanPolicy,
    /// Representation of fields no rule names.
    pub default_literal: LiteralKind,
    /// Use an exact static-table match as an indexed field.
    pub static_exact: bool,
    /// Reference names from the static table.
    pub static_name: bool,
    /// Use an exact dynamic-table match as an indexed field.
    pub dynamic_exact: bool,
    /// Reference names from the dynamic table.
    pub dynamic_name: bool,
    /// Table consulted first for exact and for name matches.
    pub prefer: TablePreference,
    /// Fields whose entry size (name + value + 32) exceeds this are not inserted: their
    /// incremental-indexing representation becomes without-indexing.
    pub max_entry_size: u32,
    /// The same for entries larger than the current dynamic table. Absent: they are sent
    /// with incremental indexing anyway (which empties the table).
    #[serde(default)]
    pub unindexed_when_too_large: bool,
    /// The same for entries larger than this percentage of the current dynamic table
    /// (nghttp2 stops at three quarters). Absent: no share of the table is a bound.
    #[serde(default)]
    pub max_entry_percent: Option<u8>,
    /// Overrides by field name; the first matching rule applies.
    #[serde(default)]
    pub rules: Vec<FieldRule>,
}

/// Appends an HPACK integer with an `n`-bit prefix; `flags` fills the bits above the prefix.
pub fn encode_int(dst: &mut BytesMut, value: usize, n: u8, flags: u8) {
    let max: usize = if n >= 8 { 0xff } else { (1usize << n) - 1 };
    if value < max {
        dst.put_u8(flags | value as u8);
        return;
    }
    dst.put_u8(flags | max as u8);
    let mut rest = value - max;
    while rest >= 0x80 {
        dst.put_u8((rest & 0x7f) as u8 | 0x80);
        rest >>= 7;
    }
    dst.put_u8(rest as u8);
}

/// One field to encode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncField<'a> {
    pub name: &'a [u8],
    pub value: &'a [u8],
    /// Handler asked for the never-indexed representation.
    pub sensitive: bool,
}

/// HPACK encoder state for one connection.
#[derive(Clone, Debug)]
pub struct Encoder {
    policy: HpackEncoderPolicy,
    table: DynamicTable,
    /// Size the peer's decoder currently assumes (last signalled or the initial 4096).
    peer_view: usize,
    /// Smallest size the table passed through since the last signal.
    pending_min: Option<usize>,
    first_block: bool,
    /// The peer has sent its table size since the last header block.
    peer_setting: bool,
}

/// Initial `SETTINGS_HEADER_TABLE_SIZE` of every HTTP/2 endpoint.
pub const DEFAULT_TABLE_SIZE: usize = 4096;

impl Encoder {
    /// A new encoder; the peer's header table size starts at the protocol default (4096).
    pub fn new(policy: HpackEncoderPolicy) -> Self {
        let eff = (policy.max_table_size as usize).min(DEFAULT_TABLE_SIZE);
        let pending_min = (eff != DEFAULT_TABLE_SIZE).then_some(eff);
        Self {
            policy,
            table: DynamicTable::new(eff),
            peer_view: DEFAULT_TABLE_SIZE,
            pending_min,
            first_block: true,
            peer_setting: false,
        }
    }

    /// The dynamic table.
    pub fn table(&self) -> &DynamicTable {
        &self.table
    }

    /// Applies the peer's `SETTINGS_HEADER_TABLE_SIZE`.
    pub fn set_peer_table_size(&mut self, peer: u32) {
        self.peer_setting = true;
        let eff = (self.policy.max_table_size.min(peer)) as usize;
        if eff != self.table.max_size() {
            self.table.set_max_size(eff);
            self.pending_min = Some(self.pending_min.map_or(eff, |m| m.min(eff)));
        }
    }

    /// Encodes one header block.
    pub fn encode(&mut self, fields: &[EncField<'_>], dst: &mut BytesMut) {
        self.emit_size_updates(dst);
        for f in fields {
            self.encode_field(f, dst);
        }
    }

    fn emit_size_updates(&mut self, dst: &mut BytesMut) {
        let first = std::mem::replace(&mut self.first_block, false);
        let current = self.table.max_size();
        match self.policy.size_update {
            SizeUpdatePolicy::Never => {
                self.pending_min = None;
            }
            SizeUpdatePolicy::OnPeerSetting => {
                if std::mem::take(&mut self.peer_setting) {
                    if let Some(min) = self.pending_min.take()
                        && min < current
                    {
                        encode_int(dst, min, 5, 0x20);
                    }
                    encode_int(dst, current, 5, 0x20);
                    self.peer_view = current;
                }
            }
            SizeUpdatePolicy::OnChange | SizeUpdatePolicy::FirstBlockAndOnChange => {
                let force =
                    first && self.policy.size_update == SizeUpdatePolicy::FirstBlockAndOnChange;
                if let Some(min) = self.pending_min.take() {
                    if min < current {
                        encode_int(dst, min, 5, 0x20);
                    }
                    encode_int(dst, current, 5, 0x20);
                    self.peer_view = current;
                } else if force {
                    encode_int(dst, current, 5, 0x20);
                    self.peer_view = current;
                }
            }
        }
    }

    fn rule(&self, name: &[u8]) -> Option<&FieldRule> {
        self.policy.rules.iter().find(|r| r.name.as_bytes() == name)
    }

    fn encode_field(&mut self, f: &EncField<'_>, dst: &mut BytesMut) {
        let p = &self.policy;
        let rule = self.rule(f.name).cloned();
        let short = rule
            .as_ref()
            .and_then(|r| r.never_indexed_below)
            .is_some_and(|n| f.value.len() < n as usize);
        let literal = if f.sensitive || short {
            LiteralKind::NeverIndexed
        } else {
            rule.as_ref()
                .and_then(|r| r.literal)
                .unwrap_or(p.default_literal)
        };
        let huff = rule.as_ref().and_then(|r| r.huffman).unwrap_or(p.huffman);
        let allow_indexed = rule
            .as_ref()
            .and_then(|r| r.indexed)
            .unwrap_or(literal != LiteralKind::NeverIndexed);
        let name_ref = rule.as_ref().and_then(|r| r.name_ref);

        if allow_indexed && let Some(idx) = self.find_exact(f.name, f.value) {
            encode_int(dst, idx, 7, 0x80);
            return;
        }
        let name_idx = match name_ref {
            Some(false) => None,
            forced => self.find_name(f.name, forced == Some(true)),
        };
        let mut kind = literal;
        let entry = DynamicTable::entry_size(f.name, f.value);
        let over_share = p.max_entry_percent.is_some_and(|percent| {
            entry.saturating_mul(100) > self.table.max_size().saturating_mul(percent.into())
        });
        if kind == LiteralKind::IncrementalIndexing
            && (over_share
                || entry > p.max_entry_size as usize
                || (p.unindexed_when_too_large && entry > self.table.max_size()))
        {
            kind = LiteralKind::WithoutIndexing;
        }
        let (n, flags) = match kind {
            LiteralKind::IncrementalIndexing => (6, 0x40),
            LiteralKind::WithoutIndexing => (4, 0x00),
            LiteralKind::NeverIndexed => (4, 0x10),
        };
        encode_int(dst, name_idx.unwrap_or(0), n, flags);
        if name_idx.is_none() {
            encode_string(dst, f.name, huff);
        }
        encode_string(dst, f.value, huff);
        if kind == LiteralKind::IncrementalIndexing {
            self.table.insert(
                Bytes::copy_from_slice(f.name),
                Bytes::copy_from_slice(f.value),
            );
        }
    }

    fn find_exact(&self, name: &[u8], value: &[u8]) -> Option<usize> {
        let p = &self.policy;
        let s = || p.static_exact.then(|| static_exact(name, value)).flatten();
        let d = || {
            p.dynamic_exact
                .then(|| self.table.find_exact(name, value))
                .flatten()
                .map(|pos| STATIC_LEN + 1 + pos)
        };
        match p.prefer {
            TablePreference::Static => s().or_else(d),
            TablePreference::Dynamic => d().or_else(s),
        }
    }

    fn find_name(&self, name: &[u8], forced: bool) -> Option<usize> {
        let p = &self.policy;
        let s = || {
            (p.static_name || forced)
                .then(|| static_name(name))
                .flatten()
        };
        let d = || {
            p.dynamic_name
                .then(|| self.table.find_name(name))
                .flatten()
                .map(|pos| STATIC_LEN + 1 + pos)
        };
        match p.prefer {
            TablePreference::Static => s().or_else(d),
            TablePreference::Dynamic => d().or_else(s),
        }
    }
}

fn encode_string(dst: &mut BytesMut, s: &[u8], policy: HuffmanPolicy) {
    let hlen = huffman::encoded_len(s);
    let use_huff = match policy {
        HuffmanPolicy::Always => true,
        HuffmanPolicy::Never => false,
        HuffmanPolicy::Shorter => hlen < s.len(),
        HuffmanPolicy::ShorterOrEqual => hlen <= s.len(),
    };
    if use_huff {
        encode_int(dst, hlen, 7, 0x80);
        huffman::encode(s, dst);
    } else {
        encode_int(dst, s.len(), 7, 0x00);
        dst.put_slice(s);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hpack::decoder::{Decoder, FieldRepresentation};

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn rfc_policy(huffman: HuffmanPolicy) -> HpackEncoderPolicy {
        HpackEncoderPolicy {
            max_table_size: 256,
            size_update: SizeUpdatePolicy::Never,
            huffman,
            default_literal: LiteralKind::IncrementalIndexing,
            static_exact: true,
            static_name: true,
            dynamic_exact: true,
            dynamic_name: true,
            prefer: TablePreference::Static,
            max_entry_size: 4096,
            unindexed_when_too_large: false,
            max_entry_percent: None,
            rules: vec![],
        }
    }

    fn fields<'a>(v: &'a [(&'a str, &'a str)]) -> Vec<EncField<'a>> {
        v.iter()
            .map(|(n, val)| EncField {
                name: n.as_bytes(),
                value: val.as_bytes(),
                sensitive: false,
            })
            .collect()
    }

    const R1: [(&str, &str); 4] = [
        (":status", "302"),
        ("cache-control", "private"),
        ("date", "Mon, 21 Oct 2013 20:13:21 GMT"),
        ("location", "https://www.example.com"),
    ];
    const R2: [(&str, &str); 4] = [
        (":status", "307"),
        ("cache-control", "private"),
        ("date", "Mon, 21 Oct 2013 20:13:21 GMT"),
        ("location", "https://www.example.com"),
    ];
    const R3: [(&str, &str); 6] = [
        (":status", "200"),
        ("cache-control", "private"),
        ("date", "Mon, 21 Oct 2013 20:13:22 GMT"),
        ("location", "https://www.example.com"),
        ("content-encoding", "gzip"),
        (
            "set-cookie",
            "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
        ),
    ];

    #[test]
    fn integers_rfc7541_c1() {
        let mut b = BytesMut::new();
        encode_int(&mut b, 10, 5, 0);
        encode_int(&mut b, 1337, 5, 0);
        encode_int(&mut b, 42, 8, 0);
        assert_eq!(hex(&b), "0a1f9a0a2a");
    }

    #[test]
    fn responses_rfc7541_c5_without_huffman() {
        let mut e = Encoder::new(rfc_policy(HuffmanPolicy::Never));
        let mut b = BytesMut::new();
        e.encode(&fields(&R1), &mut b);
        assert_eq!(
            hex(&b),
            "4803333032580770726976617465611d4d6f6e2c203231204f637420323031332032303a31333a\
             323120474d546e1768747470733a2f2f7777772e6578616d706c652e636f6d"
        );
        assert_eq!(e.table().size(), 222);
        let mut b = BytesMut::new();
        e.encode(&fields(&R2), &mut b);
        assert_eq!(hex(&b), "4803333037c1c0bf");
        assert_eq!(e.table().size(), 222);
    }

    #[test]
    fn responses_rfc7541_c6_with_huffman() {
        let mut e = Encoder::new(rfc_policy(HuffmanPolicy::Always));
        let mut b = BytesMut::new();
        e.encode(&fields(&R1), &mut b);
        assert_eq!(
            hex(&b),
            "488264025885aec3771a4b6196d07abe941054d444a8200595040b8166e082a62d1bff6e919d29ad\
             171863c78f0b97c8e9ae82ae43d3"
        );
        let mut b = BytesMut::new();
        e.encode(&fields(&R2), &mut b);
        assert_eq!(hex(&b), "4883640effc1c0bf");
        let mut b = BytesMut::new();
        e.encode(&fields(&R3), &mut b);
        assert_eq!(
            hex(&b),
            "88c16196d07abe941054d444a8200595040b8166e084a62d1bffc05a839bd9ab77ad94e7821dd7f2\
             e6c7b335dfdfcd5b3960d5af27087f3672c1ab270fb5291f9587316065c003ed4ee5b1063d5007"
        );
        assert_eq!(e.table().size(), 215);
        // A fresh decoder sharing the table size reads the same fields back.
        let mut d = Decoder::new(256);
        let mut e = Encoder::new(rfc_policy(HuffmanPolicy::Always));
        for r in [&R1[..], &R2[..], &R3[..]] {
            let mut b = BytesMut::new();
            e.encode(&fields(r), &mut b);
            let got = d.decode(&b, 1 << 20).expect("decode");
            let names: Vec<_> = got.fields.iter().map(|f| f.name.clone()).collect();
            let want: Vec<_> = r
                .iter()
                .map(|(n, _)| Bytes::copy_from_slice(n.as_bytes()))
                .collect();
            assert_eq!(names, want);
        }
    }

    #[test]
    fn huffman_policies_differ_on_equal_length() {
        // "307" is 17 bits of Huffman: 3 octets, the same as raw.
        let enc = |h| {
            let mut e = Encoder::new(rfc_policy(h));
            let mut b = BytesMut::new();
            e.encode(&fields(&[(":status", "307")]), &mut b);
            hex(&b)
        };
        assert_eq!(enc(HuffmanPolicy::Shorter), "4803333037");
        assert_eq!(enc(HuffmanPolicy::ShorterOrEqual), "4883640eff");
        assert_eq!(enc(HuffmanPolicy::Always), "4883640eff");
        assert_eq!(enc(HuffmanPolicy::Never), "4803333037");
    }

    #[test]
    fn rules_size_updates_and_sensitivity() {
        let mut p = rfc_policy(HuffmanPolicy::Never);
        p.max_table_size = 4096;
        p.size_update = SizeUpdatePolicy::FirstBlockAndOnChange;
        p.default_literal = LiteralKind::WithoutIndexing;
        p.rules.push(FieldRule {
            name: "server".into(),
            literal: Some(LiteralKind::IncrementalIndexing),
            huffman: Some(HuffmanPolicy::Always),
            indexed: None,
            name_ref: Some(false),
            never_indexed_below: None,
        });
        let mut e = Encoder::new(p);
        let mut b = BytesMut::new();
        e.encode(
            &[
                EncField {
                    name: b":status",
                    value: b"200",
                    sensitive: false,
                },
                EncField {
                    name: b"server",
                    value: b"x",
                    sensitive: false,
                },
                EncField {
                    name: b"set-cookie",
                    value: b"a",
                    sensitive: true,
                },
            ],
            &mut b,
        );
        // 3fe11f: size update 4096; 88: :status 200; 40 85 <server huff> 81 <x huff>;
        // 1f28 01 61: never-indexed, static name 55, raw "a".
        let mut want = BytesMut::new();
        want.put_slice(&[0x3f, 0xe1, 0x1f, 0x88, 0x40]);
        encode_string(&mut want, b"server", HuffmanPolicy::Always);
        encode_string(&mut want, b"x", HuffmanPolicy::Always);
        want.put_slice(&[0x1f, 0x28, 0x01, b'a']);
        assert_eq!(hex(&b), hex(&want));
        let mut d = Decoder::new(4096);
        let got = d.decode(&b, 1 << 20).expect("decode");
        assert_eq!(got.size_updates, vec![4096]);
        assert_eq!(
            got.fields[2].representation,
            FieldRepresentation::NeverIndexed
        );
        // Second block: "server: x" now comes from the dynamic table (index 62).
        let mut b = BytesMut::new();
        e.encode(
            &[EncField {
                name: b"server",
                value: b"x",
                sensitive: false,
            }],
            &mut b,
        );
        assert_eq!(hex(&b), "be");
        // Peer shrinks its table: min then final updates are signalled.
        e.set_peer_table_size(0);
        e.set_peer_table_size(100);
        let mut b = BytesMut::new();
        e.encode(&[], &mut b);
        assert_eq!(hex(&b), "203f45");
    }

    /// Whether the field that `encode` wrote last was added to the table.
    fn inserted(e: &mut Encoder, name: &str, value: &str) -> bool {
        let before = e.table().find_exact(name.as_bytes(), value.as_bytes());
        assert_eq!(before, None, "a new value");
        e.encode(&fields(&[(name, value)]), &mut BytesMut::new());
        e.table()
            .find_exact(name.as_bytes(), value.as_bytes())
            .is_some()
    }

    #[test]
    fn a_share_of_the_table_bounds_what_is_indexed() {
        let mut p = rfc_policy(HuffmanPolicy::Shorter);
        p.max_table_size = 4096;
        p.max_entry_percent = Some(75);
        let mut e = Encoder::new(p);
        // An entry is name + value + 32: 3072 is three quarters of 4096, 3073 is more.
        assert!(inserted(&mut e, "x-a", &"v".repeat(3072 - 35)));
        assert!(!inserted(&mut e, "x-b", &"v".repeat(3073 - 35)));
        // The share is of the table now in use.
        e.set_peer_table_size(1000);
        assert!(inserted(&mut e, "x-c", &"v".repeat(750 - 35)));
        assert!(!inserted(&mut e, "x-d", &"v".repeat(751 - 35)));
        e.set_peer_table_size(0);
        assert!(!inserted(&mut e, "x-e", "v"));
    }

    #[test]
    fn a_short_value_is_never_indexed() {
        let mut p = rfc_policy(HuffmanPolicy::Never);
        p.max_table_size = 4096;
        p.rules.push(FieldRule {
            name: "cookie".into(),
            literal: None,
            huffman: None,
            indexed: None,
            name_ref: None,
            never_indexed_below: Some(20),
        });
        let mut e = Encoder::new(p);
        let (short, long) = ("a".repeat(19), "a".repeat(20));
        let first = |e: &mut Encoder, v: &str| {
            let mut b = BytesMut::new();
            e.encode(&fields(&[("cookie", v)]), &mut b);
            let mut d = Decoder::new(4096);
            d.decode(&b, 1 << 20).expect("decode").fields[0].representation
        };
        assert_eq!(first(&mut e, &short), FieldRepresentation::NeverIndexed);
        assert_eq!(first(&mut e, &short), FieldRepresentation::NeverIndexed);
        assert_eq!(
            first(&mut e, &long),
            FieldRepresentation::IncrementalIndexing
        );
        assert_eq!(e.table().len(), 1);
    }
}
