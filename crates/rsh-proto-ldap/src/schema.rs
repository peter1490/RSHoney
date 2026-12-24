//! Attribute types and matching rules as data.
//!
//! The schema says, for each attribute type, which syntax its values have (and therefore how
//! equality, ordering and substring assertions compare), whether it is operational, single
//! valued, sensitive (reported in telemetry when returned) or a password. Matching rules
//! usable in extensible matches are declared by OID and names, each mapped to a built-in
//! comparison kind. Nothing here is product knowledge: it is all loaded from a descriptor.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::dn;

/// Canonical key of the attribute that names an entry's object classes.
pub const OBJECT_CLASS_KEY: &str = "objectclass";

/// Value syntax of an attribute, which selects its comparison functions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Syntax {
    /// Unicode case-folded, surrounding spaces removed, inner runs of spaces collapsed.
    CaseIgnore,
    /// As `case_ignore` without case folding.
    CaseExact,
    /// Distinguished name, compared in normalised form.
    Dn,
    /// Signed decimal integer.
    Integer,
    /// Byte-for-byte.
    Octet,
    /// `TRUE` / `FALSE`, case-insensitive.
    Boolean,
    /// Generalized time, compared as upper-cased text.
    GeneralizedTime,
    /// Digits and spaces; spaces ignored.
    Numeric,
    /// Telephone number: spaces and hyphens ignored, case-insensitive.
    Telephone,
}

/// What a matching rule does in an extensible match.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    /// Equality under a syntax.
    Equality(Syntax),
    /// Ordering (greater-or-equal) under a syntax.
    Ordering(Syntax),
    /// All bits of the assertion set in the value.
    BitAnd,
    /// Any bit of the assertion set in the value.
    BitOr,
    /// The value chain reaches the asserted DN, following the same attribute through the
    /// referenced entries (a bounded transitive closure).
    InChain,
    /// The value is the asserted DN or lies below it.
    DnSubtree,
    /// The value lies directly below the asserted DN.
    DnOneLevel,
    /// The value lies below the asserted DN.
    DnSubordinate,
    /// The asserted DN lies below the value.
    DnSuperior,
}

/// How a password attribute's written values are decoded for credential capture.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordEncoding {
    /// The value is the password.
    Plain,
    /// UTF-16LE text surrounded by double quotes.
    Utf16leQuoted,
}

/// An attribute type definition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttributeTypeDef {
    /// Primary name, in the case the directory displays it.
    pub name: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub oid: Option<String>,
    /// The attribute type this one is a subtype of (RFC 4512 §2.5.1): assertions and
    /// attribute lists naming the supertype cover it.
    #[serde(default)]
    pub sup: Option<String>,
    /// Defaults to the schema's `default_syntax`.
    #[serde(default)]
    pub syntax: Option<Syntax>,
    #[serde(default)]
    pub single_valued: bool,
    /// Returned only when requested by name or by the all-operational selector.
    #[serde(default)]
    pub operational: bool,
    /// Reported in search telemetry when returned.
    #[serde(default)]
    pub sensitive: bool,
    /// Written values are captured as credentials.
    #[serde(default)]
    pub password: Option<PasswordEncoding>,
    /// The type has an equality matching rule (otherwise equality assertions are Undefined
    /// and compare is refused).
    #[serde(default = "yes")]
    pub equality: bool,
    /// The type has an ordering matching rule (otherwise `>=` and `<=` are Undefined).
    #[serde(default = "yes")]
    pub ordering: bool,
    /// The type has a substrings matching rule (otherwise substring assertions are
    /// Undefined).
    #[serde(default = "yes")]
    pub substrings: bool,
    /// Clients may not write it (schema checks refuse writes of it).
    #[serde(default)]
    pub no_user_modification: bool,
    /// Values travel in their binary form: the `;binary` option is valid on it (RFC 4522).
    /// Only consulted where the persona lists the options it knows.
    #[serde(default)]
    pub binary_transfer: bool,
    /// The server has an equality index on the type (matters to `search.entry_order:
    /// index`).
    #[serde(default)]
    pub indexed: bool,
    /// Assertion values written in this text form are read as the binary value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_form: Option<TextForm>,
    /// Assertion values (compared without case) that stand for another value, as Active
    /// Directory reads `(objectCategory=person)` as the DN of a schema class.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub value_aliases: BTreeMap<String, String>,
    /// What a value of this syntax must look like beyond it: an assertion value that does
    /// not is undefined, and a compare of it is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_form: Option<ValueForm>,
    /// An equality assertion naming a class also matches the classes below it
    /// (`structuralObjectClass`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub subclasses_match: bool,
    /// The attribute is made up when an entry is returned: a filter finds it present and
    /// no value equal to anything (`subschemaSubentry`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub presence_only: bool,
}

/// See [`AttributeTypeDef::value_form`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueForm {
    /// `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` in hexadecimal digits.
    Uuid,
    /// A change sequence number: `YYYYmmddHHMMSS[.ffffff]Z#cccccc#sss#mmmmmm`.
    Csn,
    /// ASCII characters only (IA5String); the empty value is one.
    Ia5,
    /// The name or numeric OID of an object class the schema knows.
    ObjectClass,
    /// `TRUE` or `FALSE`.
    Boolean,
    /// PrintableString (RFC 4517 §3.2): letters, digits, space and `'()+,-./:=?`, not empty.
    PrintableString,
}

impl ValueForm {
    fn holds(self, v: &[u8]) -> bool {
        match self {
            Self::Uuid => {
                v.len() == 36
                    && v.iter().enumerate().all(|(i, b)| match i {
                        8 | 13 | 18 | 23 => *b == b'-',
                        _ => b.is_ascii_hexdigit(),
                    })
            }
            Self::Csn => is_csn(v),
            Self::Ia5 => v.is_ascii(),
            // Judged by the schema, which knows the classes.
            Self::ObjectClass => true,
            Self::Boolean => matches!(v, b"TRUE" | b"FALSE"),
            Self::PrintableString => {
                !v.is_empty()
                    && v.iter()
                        .all(|b| b.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(b))
            }
        }
    }
}

fn is_csn(v: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(v) else {
        return false;
    };
    let mut parts = text.split('#');
    let (Some(time), Some(count), Some(sid), Some(modification), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let hex = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit());
    let time = time.strip_suffix('Z').is_some_and(|t| {
        let (whole, fraction) = t.split_once('.').map_or((t, None), |(a, b)| (a, Some(b)));
        whole.len() == 14 && digits(whole) && fraction.is_none_or(digits)
    });
    time && hex(count, 6) && (hex(sid, 3) || hex(sid, 2)) && hex(modification, 6)
}

/// A text form of a binary value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TextForm {
    /// A security identifier written `S-1-5-21-...` (MS-DTYP 2.4.2).
    Sid,
    /// A GUID written `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`, braces allowed.
    Guid,
}

impl TextForm {
    /// The binary value `text` stands for; `None` when it is not of this form.
    pub fn decode(self, text: &[u8]) -> Option<Vec<u8>> {
        let text = std::str::from_utf8(text).ok()?;
        match self {
            TextForm::Sid => decode_sid(text),
            TextForm::Guid => decode_guid(text),
        }
    }
}

fn decode_sid(text: &str) -> Option<Vec<u8>> {
    let mut parts = text.split('-');
    if !parts.next()?.eq_ignore_ascii_case("S") {
        return None;
    }
    let revision: u8 = parts.next()?.parse().ok()?;
    let authority: u64 = parts.next()?.parse().ok()?;
    let mut subs = Vec::new();
    for p in parts {
        if subs.len() == 15 {
            return None;
        }
        subs.push(p.parse::<u32>().ok()?);
    }
    let mut out = vec![revision, u8::try_from(subs.len()).ok()?];
    out.extend_from_slice(authority.to_be_bytes().get(2..)?);
    for s in subs {
        out.extend_from_slice(&s.to_le_bytes());
    }
    Some(out)
}

fn decode_guid(text: &str) -> Option<Vec<u8>> {
    let text = text
        .strip_prefix('{')
        .and_then(|t| t.strip_suffix('}'))
        .unwrap_or(text);
    let groups: Vec<&str> = text.split('-').collect();
    if groups.len() != 5
        || groups.iter().map(|g| g.len()).ne([8, 4, 4, 4, 12])
        || !groups
            .iter()
            .all(|g| g.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    let mut out = Vec::with_capacity(16);
    for (i, g) in groups.iter().enumerate() {
        let mut bytes = hex::decode(g).ok()?;
        // The first three fields are little-endian in the binary form.
        if i < 3 {
            bytes.reverse();
        }
        out.extend(bytes);
    }
    Some(out)
}

fn yes() -> bool {
    true
}

impl AttributeTypeDef {
    /// A definition with the given name and every other field at its default.
    pub fn named(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            aliases: Vec::new(),
            oid: None,
            sup: None,
            syntax: None,
            single_valued: false,
            operational: false,
            sensitive: false,
            password: None,
            equality: true,
            ordering: true,
            substrings: true,
            no_user_modification: false,
            binary_transfer: false,
            indexed: false,
            text_form: None,
            value_aliases: BTreeMap::new(),
            value_form: None,
            subclasses_match: false,
            presence_only: false,
        }
    }
}

/// Kind of an object class (RFC 4512 §2.4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectClassKind {
    #[default]
    Structural,
    Auxiliary,
    Abstract,
}

/// An object class definition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectClassDef {
    pub name: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub oid: Option<String>,
    #[serde(default)]
    pub kind: ObjectClassKind,
    /// Superclasses.
    #[serde(default)]
    pub sup: Vec<String>,
    /// Required attribute types.
    #[serde(default)]
    pub must: Vec<String>,
    /// Allowed attribute types.
    #[serde(default)]
    pub may: Vec<String>,
}

/// Attribute requirements of a set of object classes, superclasses included.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClassRequirements {
    /// Canonical keys of required attributes.
    pub must: Vec<String>,
    /// Canonical keys of allowed attributes (required ones included).
    pub may: Vec<String>,
    /// Any attribute is allowed (an object class listing none, such as extensibleObject,
    /// is named in `open_classes`).
    pub open: bool,
    /// Number of structural classes named directly (superclasses not counted).
    pub structural: usize,
    /// Object class values that the schema does not define.
    pub unknown: Vec<String>,
}

/// A matching rule definition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchingRuleDef {
    pub oid: String,
    #[serde(default)]
    pub names: Vec<String>,
    pub kind: RuleKind,
    /// An assertion that names no attribute tries the rule on IA5 values only (`true`) or
    /// on other values only (`false`); unset, on any.
    #[serde(default)]
    pub ia5: Option<bool>,
}

/// The schema section of a directory descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchemaDescriptor {
    /// Syntax of attributes the schema does not list.
    pub default_syntax: Syntax,
    #[serde(default)]
    pub attributes: Vec<AttributeTypeDef>,
    #[serde(default)]
    pub matching_rules: Vec<MatchingRuleDef>,
    /// Object classes, for schema checks on writes.
    #[serde(default)]
    pub object_classes: Vec<ObjectClassDef>,
    /// Object classes that allow any attribute (such as extensibleObject).
    #[serde(default)]
    pub open_classes: Vec<String>,
    /// DNs naming attribute types the schema does not list are invalid.
    #[serde(default)]
    pub strict_dn_attribute_types: bool,
    /// DNs holding a value in the `#hex` form of RFC 4514 §2.4 are invalid.
    #[serde(default)]
    pub reject_hex_dn_values: bool,
    /// Attribute options in a DN's attribute types (`cn;lang-fr=x`) are accepted and
    /// dropped, rather than making the DN invalid (OpenLDAP).
    #[serde(default)]
    pub dn_attribute_options: bool,
    /// DN values must be UTF-8 without NUL and of their attribute's `value_form`, or the DN
    /// is invalid.
    #[serde(default)]
    pub checked_dn_values: bool,
    /// DN values are read as RFC 4514 writes them and no further (see
    /// [`dn::Dn::parse_reading`]).
    #[serde(default)]
    pub strict_dn_values: bool,
    /// DNs are read only in their plain form: a named attribute type with no space before
    /// `=`, one value per RDN, `,` between RDNs (Samba ldb).
    #[serde(default)]
    pub basic_dn_syntax: bool,
}

impl SchemaDescriptor {
    /// An empty schema with `default_syntax`.
    pub fn new(default_syntax: Syntax) -> Self {
        Self {
            default_syntax,
            attributes: Vec::new(),
            matching_rules: Vec::new(),
            object_classes: Vec::new(),
            open_classes: Vec::new(),
            strict_dn_attribute_types: false,
            reject_hex_dn_values: false,
            dn_attribute_options: false,
            checked_dn_values: false,
            strict_dn_values: false,
            basic_dn_syntax: false,
        }
    }
}

/// A schema problem.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("schema: {0}")]
pub struct SchemaError(pub String);

/// A compiled schema.
#[derive(Clone, Debug)]
pub struct Schema {
    default_syntax: Syntax,
    attrs: Vec<AttributeTypeDef>,
    /// Lower-cased name, alias or OID → index into `attrs`.
    by_name: HashMap<String, usize>,
    /// The length of the longest key of `by_name`.
    longest_name: usize,
    /// Lower-cased rule OID or name → kind.
    rules: HashMap<String, RuleKind>,
    rules_by_ia5: HashMap<String, bool>,
    classes: Vec<ObjectClassDef>,
    /// Lower-cased class name, alias or OID → index into `classes`.
    class_by_name: HashMap<String, usize>,
    open_classes: Vec<String>,
    strict_dn: bool,
    reject_hex_dn: bool,
    checked_dn_values: bool,
    strict_dn_values: bool,
    basic_dn_syntax: bool,
    dn_options: bool,
    /// Canonical key → keys of its subtypes, direct and indirect.
    subtypes: HashMap<String, Vec<String>>,
    /// Canonical key → keys of its supertypes, direct and indirect.
    supertypes: HashMap<String, Vec<String>>,
}

/// What the options of an attribute description say, to a server that knows only some.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DescriptionKind {
    /// No option, or only ones that leave the attribute itself named.
    Attribute,
    /// A known tagging option: a variant of the attribute.
    Variant,
    /// An option the server does not know, or `binary` on a type not transferred so.
    Unrecognised,
}

/// Whether a DN string writes a value in the `#hex` form: a `#` where an attribute value
/// starts, outside quotes and escapes.
fn has_hex_value(s: &[u8]) -> bool {
    let mut in_value = false;
    let mut at_start = false;
    let mut quoted = false;
    let mut i = 0usize;
    while let Some(&b) = s.get(i) {
        i = i.saturating_add(1);
        if at_start && b == b' ' {
            continue;
        }
        if at_start && b == b'#' {
            return true;
        }
        at_start = false;
        match b {
            b'\\' => i = i.saturating_add(1),
            b'"' if in_value => quoted = !quoted,
            b'=' if !in_value => {
                in_value = true;
                at_start = true;
            }
            b',' | b';' | b'+' if !quoted => in_value = false,
            _ => {}
        }
    }
    false
}

/// Whether an attribute description carries a tagging option: any option but `binary` and
/// `range=` (RFC 4512 §2.5).
pub fn has_tagging_option(desc: &str) -> bool {
    desc.split(';')
        .skip(1)
        .any(|o| !o.eq_ignore_ascii_case("binary") && !o.to_ascii_lowercase().starts_with("range="))
}

/// Lower-cased attribute description without options (`member;range=0-9` → `member`).
pub fn base_name(desc: &str) -> String {
    desc.split(';')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase()
}

impl Schema {
    /// Compiles a schema descriptor.
    pub fn from_descriptor(d: &SchemaDescriptor) -> Result<Schema, SchemaError> {
        let mut by_name = HashMap::new();
        for (i, a) in d.attributes.iter().enumerate() {
            if a.name.is_empty() || a.name.contains(';') {
                return Err(SchemaError(format!("bad attribute name {:?}", a.name)));
            }
            let mut names = vec![a.name.to_ascii_lowercase()];
            names.extend(a.aliases.iter().map(|n| n.to_ascii_lowercase()));
            if let Some(oid) = &a.oid {
                names.push(oid.to_ascii_lowercase());
            }
            for n in names {
                if by_name.insert(n.clone(), i).is_some() {
                    return Err(SchemaError(format!("attribute name {n} defined twice")));
                }
            }
        }
        let mut rules = HashMap::new();
        let mut rules_by_ia5 = HashMap::new();
        for r in &d.matching_rules {
            if let Some(ia5) = r.ia5 {
                for n in r.names.iter().chain(std::iter::once(&r.oid)) {
                    rules_by_ia5.insert(n.to_ascii_lowercase(), ia5);
                }
            }
            if !crate::persona::is_oid(&r.oid) {
                return Err(SchemaError(format!("bad matching rule OID {:?}", r.oid)));
            }
            rules.insert(r.oid.to_ascii_lowercase(), r.kind);
            for n in &r.names {
                rules.insert(n.to_ascii_lowercase(), r.kind);
            }
        }
        let mut class_by_name = HashMap::new();
        for (i, c) in d.object_classes.iter().enumerate() {
            if c.name.is_empty() {
                return Err(SchemaError("object class with an empty name".into()));
            }
            let mut names = vec![c.name.to_ascii_lowercase()];
            names.extend(c.aliases.iter().map(|n| n.to_ascii_lowercase()));
            if let Some(oid) = &c.oid {
                names.push(oid.to_ascii_lowercase());
            }
            for n in names {
                if class_by_name.insert(n.clone(), i).is_some() {
                    return Err(SchemaError(format!("object class {n} defined twice")));
                }
            }
        }
        let mut subtypes: HashMap<String, Vec<String>> = HashMap::new();
        let mut supertypes: HashMap<String, Vec<String>> = HashMap::new();
        for (i, a) in d.attributes.iter().enumerate() {
            let key = a.name.to_ascii_lowercase();
            let mut seen = vec![i];
            let mut next = a.sup.as_deref();
            while let Some(sup) = next {
                let Some(&j) = by_name.get(&sup.to_ascii_lowercase()) else {
                    return Err(SchemaError(format!("unknown supertype {sup:?}")));
                };
                if seen.contains(&j) {
                    return Err(SchemaError(format!("{key}: supertype cycle")));
                }
                seen.push(j);
                let Some(s) = d.attributes.get(j) else {
                    break;
                };
                let above = s.name.to_ascii_lowercase();
                subtypes.entry(above.clone()).or_default().push(key.clone());
                supertypes.entry(key.clone()).or_default().push(above);
                next = s.sup.as_deref();
            }
        }
        let longest_name = by_name.keys().map(String::len).max().unwrap_or_default();
        Ok(Schema {
            longest_name,
            default_syntax: d.default_syntax,
            attrs: d.attributes.clone(),
            by_name,
            rules,
            rules_by_ia5,
            classes: d.object_classes.clone(),
            class_by_name,
            open_classes: d
                .open_classes
                .iter()
                .map(|c| c.to_ascii_lowercase())
                .collect(),
            strict_dn: d.strict_dn_attribute_types,
            reject_hex_dn: d.reject_hex_dn_values,
            checked_dn_values: d.checked_dn_values,
            strict_dn_values: d.strict_dn_values,
            basic_dn_syntax: d.basic_dn_syntax,
            dn_options: d.dn_attribute_options,
            subtypes,
            supertypes,
        })
    }

    /// Keys of the subtypes of the attribute with canonical key `key`: a filter or a
    /// selection naming `key` covers them.
    pub fn subtypes(&self, key: &str) -> &[String] {
        self.subtypes.get(key).map_or(&[], Vec::as_slice)
    }

    /// Keys of the supertypes of the attribute with canonical key `key`.
    pub fn supertypes(&self, key: &str) -> &[String] {
        self.supertypes.get(key).map_or(&[], Vec::as_slice)
    }

    /// Whether the schema defines object classes (schema checks are possible).
    pub fn has_object_classes(&self) -> bool {
        !self.classes.is_empty()
    }

    /// Whether an unattributed assertion with the rule `oid_or_name` may try IA5 values
    /// only (`Some(true)`) or other values only (`Some(false)`).
    pub fn rule_ia5(&self, oid_or_name: &str) -> Option<bool> {
        self.rules_by_ia5
            .get(&oid_or_name.to_ascii_lowercase())
            .copied()
    }

    /// Whether the class `class` names is the one `of` names or lies below it.
    pub fn is_class_or_below(&self, class: &[u8], of: &[u8]) -> bool {
        let Some(of) = self.class_key(of) else {
            return false;
        };
        self.closure(std::iter::once(class))
            .into_iter()
            .filter_map(|i| self.classes.get(i))
            .any(|c| c.name.as_bytes().eq_ignore_ascii_case(&of))
    }

    /// Object class by name, alias or OID.
    pub fn object_class(&self, name: &str) -> Option<&ObjectClassDef> {
        self.class_by_name
            .get(&name.trim().to_ascii_lowercase())
            .and_then(|&i| self.classes.get(i))
    }

    /// Indexes of the classes `values` names and of all their superclasses (bounded).
    fn closure<'a>(&self, values: impl Iterator<Item = &'a [u8]>) -> Vec<usize> {
        let mut seen: Vec<usize> = Vec::new();
        let mut stack: Vec<usize> = values
            .filter_map(|v| {
                let name = String::from_utf8_lossy(v);
                self.class_by_name
                    .get(&name.trim().to_ascii_lowercase())
                    .copied()
            })
            .collect();
        while let Some(i) = stack.pop() {
            if seen.contains(&i) || seen.len() > 256 {
                continue;
            }
            seen.push(i);
            let Some(c) = self.classes.get(i) else {
                continue;
            };
            for s in &c.sup {
                if let Some(&j) = self.class_by_name.get(&s.to_ascii_lowercase()) {
                    stack.push(j);
                }
            }
        }
        seen
    }

    /// Superclasses of the classes `values` names that `values` does not list itself. An
    /// entry has them implicitly (RFC 4512 §2.4).
    pub fn implied_classes(&self, values: &[&[u8]]) -> Vec<&str> {
        let listed: HashSet<usize> = values
            .iter()
            .filter_map(|v| {
                let name = String::from_utf8_lossy(v);
                self.class_by_name
                    .get(&name.trim().to_ascii_lowercase())
                    .copied()
            })
            .collect();
        self.closure(values.iter().copied())
            .into_iter()
            .filter(|i| !listed.contains(i))
            .filter_map(|i| self.classes.get(i))
            .map(|c| c.name.as_str())
            .collect()
    }

    /// The first of the objectClass `values` that requires the attribute `key`, by itself
    /// or through its superclasses.
    pub fn requiring_class(&self, values: &[&[u8]], key: &str) -> Option<&str> {
        values.iter().find_map(|v| {
            let requires = self
                .closure(std::iter::once(*v))
                .into_iter()
                .filter_map(|i| self.classes.get(i))
                .any(|c| c.must.iter().any(|m| self.canonical(m) == key));
            requires
                .then(|| self.object_class(&String::from_utf8_lossy(v)))
                .flatten()
                .map(|c| c.name.as_str())
        })
    }

    /// The structural object class of an entry with the objectClass `values`: the structural
    /// class every other structural one among them and their superclasses is a superclass
    /// of. `Ok(None)` when there is none; `Err` when the structural classes do not form one
    /// chain (RFC 4512 §2.4.2).
    #[allow(clippy::result_unit_err)]
    pub fn structural_class(&self, values: &[&[u8]]) -> Result<Option<&ObjectClassDef>, ()> {
        let structural: Vec<&ObjectClassDef> = self
            .closure(values.iter().copied())
            .into_iter()
            .filter_map(|i| self.classes.get(i))
            .filter(|c| c.kind == ObjectClassKind::Structural)
            .collect();
        if structural.is_empty() {
            return Ok(None);
        }
        for c in &structural {
            let chain = self.closure(std::iter::once(c.name.as_bytes()));
            let covers = structural.iter().all(|other| {
                chain
                    .iter()
                    .filter_map(|&i| self.classes.get(i))
                    .any(|x| x.name == other.name)
            });
            if covers {
                return Ok(Some(c));
            }
        }
        Err(())
    }

    /// The first two structural classes named by `values` that are not on one chain.
    pub fn structural_conflict<'a>(&'a self, values: &[&[u8]]) -> Option<(&'a str, &'a str)> {
        let mut named = values
            .iter()
            .filter_map(|v| self.object_class(&String::from_utf8_lossy(v)))
            .filter(|c| c.kind == ObjectClassKind::Structural);
        let first = named.next()?;
        let above = |of: &ObjectClassDef, name: &str| {
            self.closure(std::iter::once(of.name.as_bytes()))
                .into_iter()
                .filter_map(|i| self.classes.get(i))
                .any(|c| c.name == name)
        };
        named
            .take(64)
            .find(|other| !above(first, &other.name) && !above(other, &first.name))
            .map(|other| (first.name.as_str(), other.name.as_str()))
    }

    /// Requirements of the object classes `values` (an entry's objectClass values),
    /// following superclasses (bounded).
    pub fn requirements(&self, values: &[&[u8]]) -> ClassRequirements {
        let mut req = ClassRequirements::default();
        let mut seen: Vec<usize> = Vec::new();
        let mut stack: Vec<(usize, bool)> = Vec::new();
        for v in values {
            let name = String::from_utf8_lossy(v);
            if self
                .open_classes
                .contains(&name.trim().to_ascii_lowercase())
            {
                req.open = true;
            }
            match self.class_by_name.get(&name.trim().to_ascii_lowercase()) {
                Some(&i) => stack.push((i, true)),
                None => req.unknown.push(name.into_owned()),
            }
        }
        while let Some((i, direct)) = stack.pop() {
            if seen.contains(&i) || seen.len() > 256 {
                continue;
            }
            seen.push(i);
            let Some(c) = self.classes.get(i) else {
                continue;
            };
            if direct && c.kind == ObjectClassKind::Structural {
                req.structural += 1;
            }
            if self.open_classes.contains(&c.name.to_ascii_lowercase()) {
                req.open = true;
            }
            for m in &c.must {
                let k = self.canonical(m);
                if !req.must.contains(&k) {
                    req.must.push(k.clone());
                }
                if !req.may.contains(&k) {
                    req.may.push(k);
                }
            }
            for m in &c.may {
                let k = self.canonical(m);
                if !req.may.contains(&k) {
                    req.may.push(k);
                }
            }
            for s in &c.sup {
                if let Some(&j) = self.class_by_name.get(&s.to_ascii_lowercase()) {
                    stack.push((j, false));
                }
            }
        }
        req
    }

    /// Whether `desc` has an equality rule (unknown attributes do, under the default
    /// syntax).
    pub fn has_equality(&self, desc: &str) -> bool {
        self.attr(desc).is_none_or(|a| a.equality)
    }

    /// Whether `desc` has an ordering rule.
    pub fn has_ordering(&self, desc: &str) -> bool {
        self.attr(desc).is_none_or(|a| a.ordering)
    }

    /// Whether `desc` has a substrings rule.
    pub fn has_substrings(&self, desc: &str) -> bool {
        self.attr(desc).is_none_or(|a| a.substrings)
    }

    /// Definition of attribute `desc` (options ignored, case-insensitive).
    pub fn attr(&self, desc: &str) -> Option<&AttributeTypeDef> {
        // A type longer than every listed one is not listed. Saying so must not cost its
        // length: a write asks once per value, and the sender chooses both.
        let head = desc
            .as_bytes()
            .get(..=self.longest_name)
            .unwrap_or(desc.as_bytes());
        if head.len() > self.longest_name && !head.contains(&b';') {
            return None;
        }
        self.by_name
            .get(&base_name(desc))
            .and_then(|&i| self.attrs.get(i))
    }

    /// Names, aliases and OIDs of the attributes whose values are passwords.
    pub(crate) fn password_names(&self) -> impl Iterator<Item = &str> {
        self.attrs
            .iter()
            .filter(|a| a.password.is_some())
            .flat_map(|a| {
                std::iter::once(a.name.as_str())
                    .chain(a.aliases.iter().map(String::as_str))
                    .chain(a.oid.as_deref())
            })
    }

    /// Canonical key of `desc`: the primary name lower-cased, or `desc` lower-cased without
    /// options when the schema does not list it.
    pub fn canonical(&self, desc: &str) -> String {
        match self.attr(desc) {
            Some(a) => a.name.to_ascii_lowercase(),
            None => base_name(desc),
        }
    }

    /// The key of the description `desc` where tagging options name a variant of their own: the
    /// type's key, then the options lower-cased, sorted and without repeats. The `binary`
    /// transfer option and `range=` name no variant.
    pub fn variant_key(&self, desc: &str) -> String {
        let mut options: Vec<String> = desc
            .split(';')
            .skip(1)
            .map(str::to_ascii_lowercase)
            .filter(|o| !o.is_empty() && o != "binary" && !o.starts_with("range="))
            .collect();
        options.sort_unstable();
        options.dedup();
        let mut key = self.canonical(desc);
        for o in &options {
            key.push(';');
            key.push_str(o);
        }
        key
    }

    /// Whether the description with key `wanted` names the attribute with key `held`: the same
    /// type or a supertype of it, with no option that `held` lacks. Both keys are as
    /// [`Schema::variant_key`] or [`Schema::canonical`] make them: the options are sorted, so
    /// the cost is linear in them.
    pub fn names(&self, wanted: &str, held: &str) -> bool {
        let (wanted_type, wanted_options) = wanted.split_once(';').unwrap_or((wanted, ""));
        let (held_type, held_options) = held.split_once(';').unwrap_or((held, ""));
        let mut held = held_options.split(';');
        (wanted_type == held_type || self.supertypes(held_type).iter().any(|s| s == wanted_type))
            && wanted_options
                .split(';')
                .all(|o| o.is_empty() || held.any(|h| h == o))
    }

    /// Whether the schema lists `desc`.
    pub fn is_known(&self, desc: &str) -> bool {
        self.attr(desc).is_some()
    }

    /// Syntax of `desc`.
    pub fn syntax(&self, desc: &str) -> Syntax {
        self.attr(desc)
            .and_then(|a| a.syntax)
            .unwrap_or(self.default_syntax)
    }

    /// Whether `desc` is operational.
    pub fn is_operational(&self, desc: &str) -> bool {
        self.attr(desc).is_some_and(|a| a.operational)
    }

    /// Whether `desc` is sensitive.
    pub fn is_sensitive(&self, desc: &str) -> bool {
        self.attr(desc).is_some_and(|a| a.sensitive)
    }

    /// Matching rule by OID or name.
    pub fn rule(&self, oid_or_name: &str) -> Option<RuleKind> {
        self.rules.get(&oid_or_name.to_ascii_lowercase()).copied()
    }

    /// Normalises a DN, mapping attribute types to canonical keys.
    pub fn normalize_dn(&self, s: &[u8]) -> Result<String, dn::DnError> {
        if self.strict_dn {
            let parsed = self.parse_dn(s)?;
            for rdn in &parsed.rdns {
                for ava in rdn {
                    if !self.is_known(&ava.attr) {
                        return Err(dn::DnError(format!(
                            "unknown attribute type {:?}",
                            ava.attr
                        )));
                    }
                }
            }
        }
        if self.reject_hex_dn && has_hex_value(s) {
            return Err(dn::DnError("value in hexadecimal form".into()));
        }
        if self.checked_dn_values && s.contains(&0) {
            return Err(dn::DnError("NUL byte".into()));
        }
        let parsed = self.parse_dn(s)?;
        if self.checked_dn_values {
            let bad = parsed.rdns.iter().flatten().any(|ava| {
                std::str::from_utf8(&ava.value).is_err() || !self.well_formed(&ava.attr, &ava.value)
            });
            if bad {
                return Err(dn::DnError("value not of its attribute's syntax".into()));
            }
        }
        Ok(parsed.norm_with(&|t| self.canonical(t)))
    }

    /// Whether `v` has the `value_form` of the attribute `desc` names.
    pub fn well_formed(&self, desc: &str, v: &[u8]) -> bool {
        match self.attr(desc).and_then(|a| a.value_form) {
            Some(ValueForm::ObjectClass) => self.class_key(v).is_some(),
            Some(form) => form.holds(v),
            None => true,
        }
    }

    /// Parses a DN as this directory reads them.
    pub fn parse_dn(&self, s: &[u8]) -> Result<dn::Dn, dn::DnError> {
        if self.basic_dn_syntax && !dn::is_basic_syntax(s) {
            return Err(dn::DnError("not a plain DN".into()));
        }
        dn::Dn::parse_reading(s, self.dn_options, self.strict_dn_values)
    }

    /// Classifies the options of `desc` for a server whose tagging options are those
    /// starting with one of `known` (`lang-`).
    pub fn description_kind(&self, desc: &str, known: &[String]) -> DescriptionKind {
        let mut parts = desc.split(';');
        let name = parts.next().unwrap_or_default();
        let mut kind = DescriptionKind::Attribute;
        for option in parts {
            let option = option.to_ascii_lowercase();
            if option == "binary" && self.attr(name).is_some_and(|a| a.binary_transfer) {
                continue;
            }
            if !known
                .iter()
                .any(|p| !p.is_empty() && option.starts_with(&p.to_ascii_lowercase()))
            {
                return DescriptionKind::Unrecognised;
            }
            kind = DescriptionKind::Variant;
        }
        kind
    }

    /// Normalised form of `v` under the syntax of `desc`, or `None` if `v` is not a valid
    /// value of that syntax. Used for equality and index keys. An objectClass value naming
    /// a class of the schema (by name, alias or OID) takes that class's one form.
    pub fn normalize(&self, desc: &str, v: &[u8]) -> Option<Vec<u8>> {
        if self.attr(desc).is_some() {
            let key = self.canonical(desc);
            return self.normalize_value_of(&key, self.syntax(desc), v);
        }
        // An unlisted type: of its name only whether it is objectClass matters, so the
        // name is not copied for every value of it.
        let object_class = desc
            .as_bytes()
            .split_at_checked(OBJECT_CLASS_KEY.len())
            .is_some_and(|(type_name, rest)| {
                type_name.eq_ignore_ascii_case(OBJECT_CLASS_KEY.as_bytes())
                    && rest.first().is_none_or(|b| *b == b';')
            });
        if object_class && let Some(class) = self.class_key(v) {
            return Some(class);
        }
        self.normalize_syntax(self.default_syntax, v)
    }

    /// As [`Schema::normalize`] for the canonical key `key`, comparing under `syntax`.
    pub fn normalize_value_of(&self, key: &str, syntax: Syntax, v: &[u8]) -> Option<Vec<u8>> {
        let form = self.attr(key).and_then(|a| a.value_form);
        if (key == OBJECT_CLASS_KEY || form == Some(ValueForm::ObjectClass))
            && let Some(class) = self.class_key(v)
        {
            return Some(class);
        }
        if !self.well_formed(key, v) {
            return None;
        }
        self.normalize_syntax(syntax, v)
    }

    /// The equality form of an objectClass value: the primary name, lower-cased, of the
    /// class it names by name, alias or OID. `None` when the schema defines no such class.
    pub fn class_key(&self, v: &[u8]) -> Option<Vec<u8>> {
        let name = std::str::from_utf8(v).ok()?;
        self.object_class(name)
            .map(|c| c.name.to_ascii_lowercase().into_bytes())
    }

    /// Whether the server has an equality index on the type `desc` names.
    pub fn is_indexed(&self, desc: &str) -> bool {
        self.attr(desc).is_some_and(|a| a.indexed)
    }

    /// The value an assertion on `desc` written `v` stands for, where its text form or an
    /// alias gives it another; `None` otherwise.
    pub fn assertion_value(&self, desc: &str, v: &[u8]) -> Option<Vec<u8>> {
        let a = self.attr(desc)?;
        if !a.value_aliases.is_empty()
            && let Ok(text) = std::str::from_utf8(v)
            && let Some((_, to)) = a
                .value_aliases
                .iter()
                .find(|(from, _)| from.eq_ignore_ascii_case(text))
        {
            return Some(to.clone().into_bytes());
        }
        a.text_form.and_then(|f| f.decode(v))
    }

    /// Normalised form of `v` under `syntax`.
    pub fn normalize_syntax(&self, syntax: Syntax, v: &[u8]) -> Option<Vec<u8>> {
        if syntax == Syntax::Dn && (self.dn_options || self.strict_dn_values) {
            let dn = self.parse_dn(v).ok()?;
            return Some(dn.norm_with(&|t| self.canonical(t)).into_bytes());
        }
        normalize_value(syntax, v, &|t| self.canonical(t))
    }
}

fn collapse(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut space = false;
    for ch in s.trim().chars() {
        if ch.is_whitespace() {
            space = true;
        } else {
            if space && !out.is_empty() {
                out.push(' ');
            }
            space = false;
            out.push(ch);
        }
    }
    out
}

/// Normalised form of `v` under `syntax`.
pub fn normalize_value(
    syntax: Syntax,
    v: &[u8],
    canon: &dyn Fn(&str) -> String,
) -> Option<Vec<u8>> {
    match syntax {
        Syntax::CaseIgnore => Some(match std::str::from_utf8(v) {
            Ok(s) => collapse(s).to_lowercase().into_bytes(),
            Err(_) => v.to_ascii_lowercase(),
        }),
        Syntax::CaseExact => Some(match std::str::from_utf8(v) {
            Ok(s) => collapse(s).into_bytes(),
            Err(_) => v.to_vec(),
        }),
        Syntax::Dn => dn::normalize_with(v, canon).ok().map(String::into_bytes),
        Syntax::Integer => parse_int(v).map(|i| i.to_string().into_bytes()),
        Syntax::Octet => Some(v.to_vec()),
        Syntax::Boolean => {
            let s = std::str::from_utf8(v).ok()?.trim().to_ascii_uppercase();
            (s == "TRUE" || s == "FALSE").then(|| s.into_bytes())
        }
        Syntax::GeneralizedTime => {
            let s = std::str::from_utf8(v).ok()?.trim().to_ascii_uppercase();
            // At least a date and an hour, then what a time goes on with.
            let (date, rest) = s.as_bytes().split_at_checked(10)?;
            (date.iter().all(u8::is_ascii_digit)
                && rest
                    .iter()
                    .all(|b| b.is_ascii_digit() || b".,+-Z".contains(b)))
            .then(|| s.into_bytes())
        }
        Syntax::Numeric => {
            let s: String = std::str::from_utf8(v)
                .ok()?
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            s.chars()
                .all(|c| c.is_ascii_digit())
                .then(|| s.into_bytes())
        }
        Syntax::Telephone => {
            let s: String = std::str::from_utf8(v)
                .ok()?
                .chars()
                .filter(|c| !c.is_whitespace() && *c != '-')
                .collect::<String>()
                .to_lowercase();
            Some(s.into_bytes())
        }
    }
}

/// Parses a decimal integer (surrounding spaces allowed).
pub fn parse_int(v: &[u8]) -> Option<i128> {
    let s = std::str::from_utf8(v).ok()?.trim();
    if s.is_empty() || s.len() > 40 {
        return None;
    }
    s.parse::<i128>().ok()
}

/// Orders two normalised values of `syntax`; `None` when they are not comparable.
pub fn compare_normalized(syntax: Syntax, a: &[u8], b: &[u8]) -> Option<Ordering> {
    match syntax {
        Syntax::Integer => Some(parse_int(a)?.cmp(&parse_int(b)?)),
        Syntax::Boolean => None,
        _ => Some(a.cmp(b)),
    }
}

/// Whether `syntax` supports substring assertions.
pub fn supports_substrings(syntax: Syntax) -> bool {
    matches!(
        syntax,
        Syntax::CaseIgnore
            | Syntax::CaseExact
            | Syntax::Numeric
            | Syntax::Telephone
            | Syntax::Octet
            | Syntax::Dn
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalisation() {
        let c = |t: &str| t.to_owned();
        assert_eq!(
            normalize_value(Syntax::CaseIgnore, b"  Hello   World ", &c),
            Some(b"hello world".to_vec())
        );
        assert_eq!(
            normalize_value(Syntax::Integer, b" 0042 ", &c),
            Some(b"42".to_vec())
        );
        assert_eq!(normalize_value(Syntax::Integer, b"x", &c), None);
        assert_eq!(
            normalize_value(Syntax::Boolean, b"true", &c),
            Some(b"TRUE".to_vec())
        );
        assert_eq!(
            normalize_value(Syntax::Telephone, b"+33 1-23", &c),
            Some(b"+33123".to_vec())
        );
        assert_eq!(
            compare_normalized(Syntax::Integer, b"9", b"10"),
            Some(Ordering::Less)
        );
    }
}
