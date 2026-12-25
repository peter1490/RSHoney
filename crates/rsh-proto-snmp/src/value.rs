//! SNMP values (RFC 2578 / RFC 3416 `ObjectSyntax` plus the exception values).

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::ber::{
    self, AnomalyKind, BerError, DecodeCtx, IntegerForm, LengthForm, OidForm, Tlv, UnsignedForm,
    tag,
};
use crate::oid::Oid;

/// A value carried in a variable binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// INTEGER / Integer32 (wider values only arise from tolerated overflow or stored data).
    Integer(i64),
    /// OCTET STRING.
    OctetString(Bytes),
    /// NULL.
    Null,
    /// OBJECT IDENTIFIER.
    ObjectId(Oid),
    /// IpAddress; normally four octets, other lengths are preserved.
    IpAddress(Bytes),
    /// Counter32.
    Counter32(u32),
    /// Gauge32 / Unsigned32.
    Gauge32(u32),
    /// TimeTicks (hundredths of a second).
    TimeTicks(u32),
    /// Opaque.
    Opaque(Bytes),
    /// Counter64.
    Counter64(u64),
    /// noSuchObject exception.
    NoSuchObject,
    /// noSuchInstance exception.
    NoSuchInstance,
    /// endOfMibView exception.
    EndOfMibView,
    /// Any other primitive type (NsapAddress, UInteger32, unknown), kept verbatim.
    Other {
        /// Identifier octet.
        tag: u8,
        /// Content octets.
        content: Bytes,
    },
}

/// Value types as named in descriptors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ValueType {
    /// INTEGER.
    Integer,
    /// OCTET STRING.
    OctetString,
    /// NULL.
    Null,
    /// OBJECT IDENTIFIER.
    Oid,
    /// IpAddress.
    IpAddress,
    /// Counter32.
    Counter32,
    /// Gauge32 (also written Unsigned32).
    #[serde(alias = "unsigned32")]
    Gauge32,
    /// TimeTicks.
    Timeticks,
    /// Opaque.
    Opaque,
    /// Counter64.
    Counter64,
    /// NsapAddress.
    NsapAddress,
    /// UInteger32.
    Uinteger32,
}

impl ValueType {
    /// The identifier octet of this type.
    pub fn tag(self) -> u8 {
        match self {
            ValueType::Integer => tag::INTEGER,
            ValueType::OctetString => tag::OCTET_STRING,
            ValueType::Null => tag::NULL,
            ValueType::Oid => tag::OID,
            ValueType::IpAddress => tag::IP_ADDRESS,
            ValueType::Counter32 => tag::COUNTER32,
            ValueType::Gauge32 => tag::GAUGE32,
            ValueType::Timeticks => tag::TIMETICKS,
            ValueType::Opaque => tag::OPAQUE,
            ValueType::Counter64 => tag::COUNTER64,
            ValueType::NsapAddress => tag::NSAP_ADDRESS,
            ValueType::Uinteger32 => tag::UINTEGER32,
        }
    }

    /// The type of an identifier octet, if it is a data type.
    pub fn from_tag(t: u8) -> Option<Self> {
        Some(match t {
            tag::INTEGER => ValueType::Integer,
            tag::OCTET_STRING => ValueType::OctetString,
            tag::NULL => ValueType::Null,
            tag::OID => ValueType::Oid,
            tag::IP_ADDRESS => ValueType::IpAddress,
            tag::COUNTER32 => ValueType::Counter32,
            tag::GAUGE32 => ValueType::Gauge32,
            tag::TIMETICKS => ValueType::Timeticks,
            tag::OPAQUE => ValueType::Opaque,
            tag::COUNTER64 => ValueType::Counter64,
            tag::NSAP_ADDRESS => ValueType::NsapAddress,
            tag::UINTEGER32 => ValueType::Uinteger32,
            _ => return None,
        })
    }
}

/// How values are encoded (persona data).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValueEncoding {
    /// Length octets of value elements.
    pub length: LengthForm,
    /// INTEGER values.
    pub integer: IntegerForm,
    /// Counter32, Gauge32, TimeTicks, Counter64, UInteger32.
    pub unsigned: UnsignedForm,
    /// Identifiers with fewer than two arcs.
    pub oid: OidForm,
}

impl Value {
    /// Identifier octet this value encodes with.
    pub fn tag(&self) -> u8 {
        match self {
            Value::Integer(_) => tag::INTEGER,
            Value::OctetString(_) => tag::OCTET_STRING,
            Value::Null => tag::NULL,
            Value::ObjectId(_) => tag::OID,
            Value::IpAddress(_) => tag::IP_ADDRESS,
            Value::Counter32(_) => tag::COUNTER32,
            Value::Gauge32(_) => tag::GAUGE32,
            Value::TimeTicks(_) => tag::TIMETICKS,
            Value::Opaque(_) => tag::OPAQUE,
            Value::Counter64(_) => tag::COUNTER64,
            Value::NoSuchObject => tag::NO_SUCH_OBJECT,
            Value::NoSuchInstance => tag::NO_SUCH_INSTANCE,
            Value::EndOfMibView => tag::END_OF_MIB_VIEW,
            Value::Other { tag, .. } => *tag,
        }
    }

    /// True for the three exception values.
    pub fn is_exception(&self) -> bool {
        matches!(
            self,
            Value::NoSuchObject | Value::NoSuchInstance | Value::EndOfMibView
        )
    }

    /// Content octets under `enc`.
    pub fn encode_content(&self, enc: &ValueEncoding) -> Vec<u8> {
        match self {
            Value::Integer(v) => ber::encode_signed(*v, enc.integer),
            Value::OctetString(b) | Value::IpAddress(b) | Value::Opaque(b) => b.to_vec(),
            Value::Null | Value::NoSuchObject | Value::NoSuchInstance | Value::EndOfMibView => {
                Vec::new()
            }
            Value::ObjectId(o) => ber::encode_oid_content(o.arcs(), enc.oid),
            Value::Counter32(v) | Value::Gauge32(v) | Value::TimeTicks(v) => {
                ber::encode_unsigned(u64::from(*v), enc.unsigned)
            }
            Value::Counter64(v) => ber::encode_unsigned(*v, enc.unsigned),
            Value::Other { content, .. } => content.to_vec(),
        }
    }

    /// The whole element under `enc`.
    pub fn encode(&self, enc: &ValueEncoding) -> Vec<u8> {
        ber::tlv(self.tag(), &self.encode_content(enc), enc.length)
    }

    /// Decodes a value element.
    pub fn decode(tlv: &Tlv, data: &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Value, BerError> {
        let c = tlv.content(data);
        let off = tlv.content_start;
        let bytes = || Bytes::copy_from_slice(c);
        Ok(match tlv.tag {
            tag::INTEGER => Value::Integer(i64::from(ber::decode_i32(c, off, ctx)?)),
            tag::OCTET_STRING => Value::OctetString(bytes()),
            tag::NULL | tag::NO_SUCH_OBJECT | tag::NO_SUCH_INSTANCE | tag::END_OF_MIB_VIEW => {
                if !c.is_empty() {
                    ctx.note(
                        AnomalyKind::NullWithContent,
                        off,
                        ctx.opts.null_with_content,
                    )?;
                }
                match tlv.tag {
                    tag::NULL => Value::Null,
                    tag::NO_SUCH_OBJECT => Value::NoSuchObject,
                    tag::NO_SUCH_INSTANCE => Value::NoSuchInstance,
                    _ => Value::EndOfMibView,
                }
            }
            tag::OID => Value::ObjectId(ber::decode_oid(c, off, ctx)?),
            tag::IP_ADDRESS => {
                if c.len() != 4 {
                    ctx.note(
                        AnomalyKind::IpAddressLength,
                        off,
                        ctx.opts.ip_address_length.unwrap_or(ber::Tolerance::Accept),
                    )?;
                }
                Value::IpAddress(bytes())
            }
            tag::COUNTER32 => Value::Counter32(ber::decode_unsigned(c, off, 32, ctx)? as u32),
            tag::GAUGE32 => Value::Gauge32(ber::decode_unsigned(c, off, 32, ctx)? as u32),
            tag::TIMETICKS => Value::TimeTicks(ber::decode_unsigned(c, off, 32, ctx)? as u32),
            tag::OPAQUE => Value::Opaque(bytes()),
            tag::COUNTER64 => Value::Counter64(ber::decode_unsigned(c, off, 64, ctx)?),
            t => {
                let rules = ctx.opts.other_value_types.as_deref();
                let listed = rules.is_some_and(|rules| {
                    rules.iter().any(|r| {
                        r.tag == t
                            && c.len() >= r.min_octets
                            && r.max_octets.is_none_or(|max| c.len() <= max)
                            && !(r.unsigned
                                && r.max_octets == Some(c.len())
                                && c.first().is_some_and(|&b| b != 0))
                    })
                });
                // Constructed encodings are never valid for an SNMP value unless the persona
                // names them.
                if t & 0x20 != 0 && !listed {
                    return Err(BerError::UnexpectedTag {
                        offset: tlv.start,
                        found: t,
                    });
                }
                let tolerance = match rules {
                    Some(_) if listed => ber::Tolerance::Accept,
                    Some(_) => ber::Tolerance::Reject,
                    None => ctx.opts.unknown_value_type,
                };
                ctx.note(AnomalyKind::UnexpectedValueType, tlv.start, tolerance)?;
                Value::Other {
                    tag: t,
                    content: bytes(),
                }
            }
        })
    }

    /// The descriptor type of this value, if it is a data value.
    pub fn value_type(&self) -> Option<ValueType> {
        ValueType::from_tag(self.tag())
    }

    /// A short type name for telemetry.
    pub fn type_name(&self) -> &'static str {
        match self {
            Value::Integer(_) => "integer",
            Value::OctetString(_) => "octet-string",
            Value::Null => "null",
            Value::ObjectId(_) => "oid",
            Value::IpAddress(_) => "ip-address",
            Value::Counter32(_) => "counter32",
            Value::Gauge32(_) => "gauge32",
            Value::TimeTicks(_) => "timeticks",
            Value::Opaque(_) => "opaque",
            Value::Counter64(_) => "counter64",
            Value::NoSuchObject => "no-such-object",
            Value::NoSuchInstance => "no-such-instance",
            Value::EndOfMibView => "end-of-mib-view",
            Value::Other { .. } => "other",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ber::{Cursor, DecodeOptions, EmptyOidForm, SingleArcForm};

    fn enc() -> ValueEncoding {
        ValueEncoding {
            length: LengthForm::Minimal,
            integer: IntegerForm::Minimal,
            unsigned: UnsignedForm {
                leading_zero: true,
                min_octets: 0,
            },
            oid: OidForm {
                empty: EmptyOidForm::ZeroLength,
                single_arc: SingleArcForm::Times40,
            },
        }
    }

    #[test]
    fn round_trip_all_types() {
        let values = vec![
            Value::Integer(-5),
            Value::OctetString(Bytes::from_static(b"abc")),
            Value::Null,
            Value::ObjectId("1.3.6.1.4.1.32473".parse().unwrap()),
            Value::IpAddress(Bytes::from_static(&[192, 0, 2, 1])),
            Value::Counter32(u32::MAX),
            Value::Gauge32(7),
            Value::TimeTicks(123_456),
            Value::Opaque(Bytes::from_static(&[0x9f, 0x78, 0x04, 0, 0, 0, 0])),
            Value::Counter64(u64::MAX),
            Value::NoSuchObject,
            Value::NoSuchInstance,
            Value::EndOfMibView,
            Value::Other {
                tag: 0x47,
                content: Bytes::from_static(&[1]),
            },
        ];
        let opts = DecodeOptions::strict();
        for v in values {
            let bytes = v.encode(&enc());
            let mut ctx = DecodeCtx::new(&opts);
            let mut cur = Cursor::new(&bytes);
            let tlv = cur.read_tlv(&mut ctx).unwrap();
            let back = Value::decode(&tlv, &bytes, &mut ctx).unwrap();
            assert_eq!(back, v);
        }
    }
}
