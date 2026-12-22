//! Passwords that travel in fields of their own: values written, deleted, compared and
//! asserted by a filter. Each is taken out for a credential event, and as many `*` stand in
//! its place in the event of the operation.

use rsh_base::CapturedSecret;

use crate::filter::{Filter, SubstringPart};
use crate::octets::Octets;
use crate::schema::{PasswordEncoding, Schema};

/// Names under which a password travels, whatever the schema marks.
pub(crate) const PASSWORD_NAMES: [&str; 4] =
    ["userpassword", "unicodepwd", "authpassword", "2.5.4.35"];

/// A password taken out of a filter.
pub(crate) struct Taken {
    /// The attribute it was asserted of.
    pub attribute: Octets,
    pub secret: CapturedSecret,
}

/// How a value of `attribute` reads, when it is a password.
pub(crate) fn password_kind(schema: &Schema, attribute: &[u8]) -> Option<PasswordEncoding> {
    let name = String::from_utf8_lossy(attribute);
    if let Some(kind) = schema.attr(&name).and_then(|d| d.password) {
        return Some(kind);
    }
    let base = name.split(';').next().unwrap_or_default();
    PASSWORD_NAMES
        .iter()
        .any(|n| base.eq_ignore_ascii_case(n))
        .then(|| {
            if base.eq_ignore_ascii_case("unicodepwd") {
                PasswordEncoding::Utf16leQuoted
            } else {
                PasswordEncoding::Plain
            }
        })
}

fn as_text(bytes: &[u8]) -> CapturedSecret {
    match std::str::from_utf8(bytes) {
        Ok(s) => CapturedSecret::Plaintext {
            password: s.to_owned(),
        },
        Err(_) => CapturedSecret::PlaintextBytes {
            password: bytes.to_vec(),
        },
    }
}

/// The password a written value stands for.
pub(crate) fn decode_password(encoding: PasswordEncoding, value: &[u8]) -> CapturedSecret {
    match encoding {
        PasswordEncoding::Plain => as_text(value),
        PasswordEncoding::Utf16leQuoted => {
            let units: Vec<u16> = value
                .chunks(2)
                .map(|c| {
                    let lo = c.first().copied().unwrap_or(0);
                    let hi = c.get(1).copied().unwrap_or(0);
                    u16::from_le_bytes([lo, hi])
                })
                .collect();
            match String::from_utf16(&units) {
                Ok(s) if value.len().is_multiple_of(2) => {
                    let inner = s
                        .strip_prefix('"')
                        .and_then(|x| x.strip_suffix('"'))
                        .unwrap_or(&s);
                    CapturedSecret::Plaintext {
                        password: inner.to_owned(),
                    }
                }
                _ => CapturedSecret::PlaintextBytes {
                    password: value.to_vec(),
                },
            }
        }
    }
}

/// `value` with every byte hidden: its length is what stays.
pub(crate) fn stars(value: &Octets) -> Octets {
    Octets(vec![b'*'; value.0.len()])
}

/// Hides `value` if `attribute` holds passwords, and returns what it was.
pub(crate) fn take(
    schema: &Schema,
    attribute: &[u8],
    value: &mut Octets,
) -> Option<CapturedSecret> {
    let kind = password_kind(schema, attribute)?;
    if value.0.is_empty() {
        return None;
    }
    let secret = decode_password(kind, &value.0);
    *value = stars(value);
    Some(secret)
}

/// Whether `bytes` name a password attribute.
pub(crate) fn names_password(schema: &Schema, bytes: &[u8]) -> bool {
    PASSWORD_NAMES
        .iter()
        .copied()
        .chain(schema.password_names())
        .any(|n| {
            !n.is_empty()
                && bytes
                    .windows(n.len())
                    .any(|w| w.eq_ignore_ascii_case(n.as_bytes()))
        })
}

/// Hides every password `filter` asserts and adds each one to `out`.
pub(crate) fn take_from_filter(schema: &Schema, filter: &mut Filter, out: &mut Vec<Taken>) {
    let one = |attribute: &Octets, value: &mut Octets, out: &mut Vec<Taken>| {
        if let Some(secret) = take(schema, &attribute.0, value) {
            out.push(Taken {
                attribute: attribute.clone(),
                secret,
            });
        }
    };
    match filter {
        Filter::And(items) | Filter::Or(items) => {
            for item in items {
                take_from_filter(schema, item, out);
            }
        }
        Filter::Not(inner) => take_from_filter(schema, inner, out),
        Filter::Equality(a)
        | Filter::GreaterOrEqual(a)
        | Filter::LessOrEqual(a)
        | Filter::Approx(a) => one(&a.attribute, &mut a.value, out),
        Filter::Substrings(s) => {
            for part in &mut s.parts {
                let (SubstringPart::Initial(v) | SubstringPart::Any(v) | SubstringPart::Final(v)) =
                    part;
                one(&s.attribute, v, out);
            }
        }
        Filter::Extensible(e) => {
            if let Some(attribute) = &e.attribute {
                one(attribute, &mut e.value, out);
            }
        }
        Filter::Present(_) => {}
        // A choice the codec does not know cannot be taken apart: all of it is hidden.
        Filter::Unknown { content, raw, .. } => {
            if names_password(schema, &content.0) {
                out.push(Taken {
                    attribute: Octets::from("unread-filter"),
                    secret: CapturedSecret::PlaintextBytes {
                        password: content.0.clone(),
                    },
                });
                *content = stars(content);
                *raw = stars(raw);
            }
        }
    }
}
