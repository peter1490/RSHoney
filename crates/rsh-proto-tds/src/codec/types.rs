//! `TYPE_INFO` (column and parameter types) and `TYPE_VARBYTE` (values).
//!
//! Values are kept raw ([`RawValue`]): the bytes of the value without its length prefix, or
//! the concatenated chunks of a partially-length-prefixed (PLP) value. Types the codec does
//! not model (UDT, table-valued parameters) are reported as [`CodecError::Unsupported`] so the
//! caller can keep the rest of the message raw.

use serde::{Deserialize, Serialize};

use super::{CodecError, Cursor, ucs2};

/// Type codes.
pub mod code {
    #![allow(missing_docs)]
    pub const NULL: u8 = 0x1F;
    pub const INT1: u8 = 0x30;
    pub const BIT: u8 = 0x32;
    pub const INT2: u8 = 0x34;
    pub const INT4: u8 = 0x38;
    pub const DATETIM4: u8 = 0x3A;
    pub const FLT4: u8 = 0x3B;
    pub const MONEY: u8 = 0x3C;
    pub const DATETIME: u8 = 0x3D;
    pub const FLT8: u8 = 0x3E;
    pub const MONEY4: u8 = 0x7A;
    pub const INT8: u8 = 0x7F;
    pub const GUID: u8 = 0x24;
    pub const INTN: u8 = 0x26;
    pub const DECIMAL: u8 = 0x37;
    pub const NUMERIC: u8 = 0x3F;
    pub const BITN: u8 = 0x68;
    pub const DECIMALN: u8 = 0x6A;
    pub const NUMERICN: u8 = 0x6C;
    pub const FLTN: u8 = 0x6D;
    pub const MONEYN: u8 = 0x6E;
    pub const DATETIMN: u8 = 0x6F;
    pub const DATEN: u8 = 0x28;
    pub const TIMEN: u8 = 0x29;
    pub const DATETIME2N: u8 = 0x2A;
    pub const DATETIMEOFFSETN: u8 = 0x2B;
    pub const CHAR: u8 = 0x2F;
    pub const VARCHAR: u8 = 0x27;
    pub const BINARY: u8 = 0x2D;
    pub const VARBINARY: u8 = 0x25;
    pub const BIGVARBINARY: u8 = 0xA5;
    pub const BIGVARCHAR: u8 = 0xA7;
    pub const BIGBINARY: u8 = 0xAD;
    pub const BIGCHAR: u8 = 0xAF;
    pub const NVARCHAR: u8 = 0xE7;
    pub const NCHAR: u8 = 0xEF;
    pub const XML: u8 = 0xF1;
    pub const UDT: u8 = 0xF0;
    pub const TEXT: u8 = 0x23;
    pub const IMAGE: u8 = 0x22;
    pub const NTEXT: u8 = 0x63;
    pub const SSVARIANT: u8 = 0x62;
}

/// Size of a fixed-length type's value.
pub fn fixed_size(ty: u8) -> Option<usize> {
    Some(match ty {
        code::NULL => 0,
        code::INT1 | code::BIT => 1,
        code::INT2 => 2,
        code::INT4 | code::DATETIM4 | code::FLT4 | code::MONEY4 => 4,
        code::MONEY | code::DATETIME | code::FLT8 | code::INT8 => 8,
        _ => return None,
    })
}

fn has_collation(ty: u8) -> bool {
    matches!(
        ty,
        code::BIGVARCHAR | code::BIGCHAR | code::NVARCHAR | code::NCHAR | code::TEXT | code::NTEXT
    )
}

/// Length that marks a PLP (`MAX`) column.
pub const PLP_MARKER: u16 = 0xFFFF;
const PLP_NULL: u64 = u64::MAX;
const PLP_UNKNOWN_LEN: u64 = u64::MAX - 1;

/// A type description.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "class", rename_all = "snake_case")]
pub enum TypeInfo {
    /// Fixed-length type.
    Fixed {
        /// Type code.
        ty: u8,
    },
    /// One-byte maximum length.
    ByteLen {
        /// Type code.
        ty: u8,
        /// Maximum length.
        len: u8,
    },
    /// Decimal or numeric.
    Decimal {
        /// Type code.
        ty: u8,
        /// Maximum length.
        len: u8,
        /// Precision.
        precision: u8,
        /// Scale.
        scale: u8,
    },
    /// `date`.
    Date,
    /// `time`, `datetime2`, `datetimeoffset`.
    Scaled {
        /// Type code.
        ty: u8,
        /// Fractional-second scale.
        scale: u8,
    },
    /// Two-byte maximum length; [`PLP_MARKER`] means `MAX`.
    ShortLen {
        /// Type code.
        ty: u8,
        /// Maximum length in bytes.
        len: u16,
        /// Collation, for character types.
        collation: Option<[u8; 5]>,
    },
    /// Four-byte maximum length (`text`, `ntext`, `image`).
    LongLen {
        /// Type code.
        ty: u8,
        /// Maximum length.
        len: u32,
        /// Collation, for character types.
        collation: Option<[u8; 5]>,
    },
    /// `sql_variant`.
    Variant {
        /// Maximum length.
        len: u32,
    },
    /// `xml` (always PLP).
    Xml {
        /// Schema collection: database, owning schema, collection.
        schema: Option<(String, String, String)>,
    },
}

/// Where a value appears; `text`/`ntext`/`image` values differ between rows and parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValueContext {
    /// A row in a result set.
    Row,
    /// A remote-procedure-call parameter or return value.
    Param,
}

/// A value without its length prefix.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawValue {
    /// The value is NULL.
    pub null: bool,
    /// The value bytes (PLP chunks concatenated).
    #[serde(with = "super::hex_bytes")]
    pub data: Vec<u8>,
    /// Text pointer and timestamp of a `text`/`ntext`/`image` row value.
    #[serde(with = "super::hex_bytes")]
    pub text_ptr: Vec<u8>,
}

impl RawValue {
    /// A non-null value.
    pub fn new(data: Vec<u8>) -> Self {
        Self {
            null: false,
            data,
            text_ptr: Vec::new(),
        }
    }

    /// NULL.
    pub fn null() -> Self {
        Self {
            null: true,
            ..Self::default()
        }
    }
}

fn b_varchar(c: &mut Cursor<'_>) -> Result<String, CodecError> {
    let n = usize::from(c.u8()?);
    Ok(ucs2::decode_lossy(c.take(n * 2)?))
}

fn us_varchar(c: &mut Cursor<'_>) -> Result<String, CodecError> {
    let n = usize::from(c.u16_le()?);
    Ok(ucs2::decode_lossy(c.take(n * 2)?))
}

/// Parses a `TYPE_INFO`.
pub(crate) fn parse_type_info(c: &mut Cursor<'_>) -> Result<TypeInfo, CodecError> {
    let at = c.pos();
    let ty = c.u8()?;
    if fixed_size(ty).is_some() {
        return Ok(TypeInfo::Fixed { ty });
    }
    Ok(match ty {
        code::GUID
        | code::INTN
        | code::BITN
        | code::FLTN
        | code::MONEYN
        | code::DATETIMN
        | code::CHAR
        | code::VARCHAR
        | code::BINARY
        | code::VARBINARY => TypeInfo::ByteLen { ty, len: c.u8()? },
        code::DECIMAL | code::NUMERIC | code::DECIMALN | code::NUMERICN => TypeInfo::Decimal {
            ty,
            len: c.u8()?,
            precision: c.u8()?,
            scale: c.u8()?,
        },
        code::DATEN => TypeInfo::Date,
        code::TIMEN | code::DATETIME2N | code::DATETIMEOFFSETN => {
            let scale = c.u8()?;
            if scale > 7 {
                return Err(CodecError::invalid(at, format!("scale {scale} above 7")));
            }
            TypeInfo::Scaled { ty, scale }
        }
        code::BIGVARBINARY
        | code::BIGVARCHAR
        | code::BIGBINARY
        | code::BIGCHAR
        | code::NVARCHAR
        | code::NCHAR => {
            let len = c.u16_le()?;
            let collation = if has_collation(ty) {
                Some(c.array::<5>()?)
            } else {
                None
            };
            TypeInfo::ShortLen { ty, len, collation }
        }
        code::TEXT | code::NTEXT | code::IMAGE => {
            let len = c.u32_le()?;
            let collation = if has_collation(ty) {
                Some(c.array::<5>()?)
            } else {
                None
            };
            TypeInfo::LongLen { ty, len, collation }
        }
        code::SSVARIANT => TypeInfo::Variant { len: c.u32_le()? },
        code::XML => {
            let present = c.u8()?;
            let schema = if present != 0 {
                Some((b_varchar(c)?, b_varchar(c)?, us_varchar(c)?))
            } else {
                None
            };
            TypeInfo::Xml { schema }
        }
        _ => {
            return Err(CodecError::Unsupported {
                offset: at,
                what: format!("type {ty:#04x}"),
            });
        }
    })
}

fn put_b_varchar(out: &mut Vec<u8>, s: &str) -> Result<(), CodecError> {
    let n = u8::try_from(ucs2::units(s))
        .map_err(|_| CodecError::Limit("B_VARCHAR over 255 characters".into()))?;
    out.push(n);
    out.extend_from_slice(&ucs2::encode(s));
    Ok(())
}

fn put_us_varchar(out: &mut Vec<u8>, s: &str) -> Result<(), CodecError> {
    let n = u16::try_from(ucs2::units(s))
        .map_err(|_| CodecError::Limit("US_VARCHAR over 65535 characters".into()))?;
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(&ucs2::encode(s));
    Ok(())
}

/// Encodes a `TYPE_INFO`.
pub fn encode_type_info(t: &TypeInfo, out: &mut Vec<u8>) -> Result<(), CodecError> {
    match t {
        TypeInfo::Fixed { ty } => out.push(*ty),
        TypeInfo::ByteLen { ty, len } => out.extend_from_slice(&[*ty, *len]),
        TypeInfo::Decimal {
            ty,
            len,
            precision,
            scale,
        } => out.extend_from_slice(&[*ty, *len, *precision, *scale]),
        TypeInfo::Date => out.push(code::DATEN),
        TypeInfo::Scaled { ty, scale } => out.extend_from_slice(&[*ty, *scale]),
        TypeInfo::ShortLen { ty, len, collation } => {
            out.push(*ty);
            out.extend_from_slice(&len.to_le_bytes());
            if let Some(c) = collation {
                out.extend_from_slice(c);
            }
        }
        TypeInfo::LongLen { ty, len, collation } => {
            out.push(*ty);
            out.extend_from_slice(&len.to_le_bytes());
            if let Some(c) = collation {
                out.extend_from_slice(c);
            }
        }
        TypeInfo::Variant { len } => {
            out.push(code::SSVARIANT);
            out.extend_from_slice(&len.to_le_bytes());
        }
        TypeInfo::Xml { schema } => {
            out.push(code::XML);
            match schema {
                None => out.push(0),
                Some((db, owner, coll)) => {
                    out.push(1);
                    put_b_varchar(out, db)?;
                    put_b_varchar(out, owner)?;
                    put_us_varchar(out, coll)?;
                }
            }
        }
    }
    Ok(())
}

impl TypeInfo {
    /// Type code.
    pub fn code(&self) -> u8 {
        match self {
            TypeInfo::Fixed { ty }
            | TypeInfo::ByteLen { ty, .. }
            | TypeInfo::Decimal { ty, .. }
            | TypeInfo::Scaled { ty, .. }
            | TypeInfo::ShortLen { ty, .. }
            | TypeInfo::LongLen { ty, .. } => *ty,
            TypeInfo::Date => code::DATEN,
            TypeInfo::Variant { .. } => code::SSVARIANT,
            TypeInfo::Xml { .. } => code::XML,
        }
    }

    /// The value is sent as PLP chunks.
    pub fn is_plp(&self) -> bool {
        matches!(
            self,
            TypeInfo::ShortLen {
                len: PLP_MARKER,
                ..
            } | TypeInfo::Xml { .. }
        )
    }

    /// Column metadata of this type carries a table name (`text`, `ntext`, `image`).
    pub fn has_table_name(&self) -> bool {
        matches!(self, TypeInfo::LongLen { .. })
    }
}

/// Parses a value of type `t`, refusing values longer than `max_len`.
pub(crate) fn parse_value(
    c: &mut Cursor<'_>,
    t: &TypeInfo,
    ctx: ValueContext,
    max_len: usize,
) -> Result<RawValue, CodecError> {
    let at = c.pos();
    let limit = |n: usize| {
        if n > max_len {
            Err(CodecError::Limit(format!(
                "value of {n} bytes at offset {at} above {max_len}"
            )))
        } else {
            Ok(n)
        }
    };
    if t.is_plp() {
        let total = c.u64_le()?;
        if total == PLP_NULL {
            return Ok(RawValue::null());
        }
        if total != PLP_UNKNOWN_LEN {
            limit(usize::try_from(total).unwrap_or(usize::MAX))?;
        }
        let mut data = Vec::new();
        loop {
            let n = usize::try_from(c.u32_le()?).unwrap_or(usize::MAX);
            if n == 0 {
                break;
            }
            limit(data.len().saturating_add(n))?;
            data.extend_from_slice(c.take(n)?);
        }
        return Ok(RawValue::new(data));
    }
    match t {
        TypeInfo::Fixed { ty } => {
            let n = fixed_size(*ty).unwrap_or(0);
            Ok(RawValue::new(c.take(n)?.to_vec()))
        }
        TypeInfo::ByteLen { .. }
        | TypeInfo::Decimal { .. }
        | TypeInfo::Date
        | TypeInfo::Scaled { .. } => {
            let n = usize::from(c.u8()?);
            if n == 0 {
                return Ok(RawValue::null());
            }
            Ok(RawValue::new(c.take(n)?.to_vec()))
        }
        TypeInfo::ShortLen { .. } => {
            let n = c.u16_le()?;
            if n == u16::MAX {
                return Ok(RawValue::null());
            }
            let n = limit(usize::from(n))?;
            Ok(RawValue::new(c.take(n)?.to_vec()))
        }
        TypeInfo::LongLen { .. } => match ctx {
            ValueContext::Row => {
                let ptr_len = usize::from(c.u8()?);
                if ptr_len == 0 {
                    return Ok(RawValue::null());
                }
                let mut text_ptr = c.take(ptr_len)?.to_vec();
                text_ptr.extend_from_slice(c.take(8)?);
                let n = limit(usize::try_from(c.u32_le()?).unwrap_or(usize::MAX))?;
                Ok(RawValue {
                    null: false,
                    data: c.take(n)?.to_vec(),
                    text_ptr,
                })
            }
            ValueContext::Param => {
                let n = c.u32_le()?;
                if n == u32::MAX {
                    return Ok(RawValue::null());
                }
                let n = limit(usize::try_from(n).unwrap_or(usize::MAX))?;
                Ok(RawValue::new(c.take(n)?.to_vec()))
            }
        },
        TypeInfo::Variant { .. } => {
            let n = c.u32_le()?;
            if n == 0 {
                return Ok(RawValue::null());
            }
            let n = limit(usize::try_from(n).unwrap_or(usize::MAX))?;
            Ok(RawValue::new(c.take(n)?.to_vec()))
        }
        TypeInfo::Xml { .. } => Err(CodecError::invalid(at, "xml is PLP")),
    }
}

/// Encodes a value of type `t`.
pub fn encode_value(
    t: &TypeInfo,
    v: &RawValue,
    ctx: ValueContext,
    out: &mut Vec<u8>,
) -> Result<(), CodecError> {
    let too_long = || CodecError::Limit("value too long for its type".into());
    if t.is_plp() {
        if v.null {
            out.extend_from_slice(&PLP_NULL.to_le_bytes());
            return Ok(());
        }
        out.extend_from_slice(&(v.data.len() as u64).to_le_bytes());
        if !v.data.is_empty() {
            let n = u32::try_from(v.data.len()).map_err(|_| too_long())?;
            out.extend_from_slice(&n.to_le_bytes());
            out.extend_from_slice(&v.data);
        }
        out.extend_from_slice(&0u32.to_le_bytes());
        return Ok(());
    }
    match t {
        TypeInfo::Fixed { ty } => {
            let n = fixed_size(*ty).unwrap_or(0);
            if v.null || v.data.len() != n {
                return Err(CodecError::Limit(format!(
                    "fixed type {ty:#04x} needs exactly {n} bytes"
                )));
            }
            out.extend_from_slice(&v.data);
        }
        TypeInfo::ByteLen { .. }
        | TypeInfo::Decimal { .. }
        | TypeInfo::Date
        | TypeInfo::Scaled { .. } => {
            if v.null {
                out.push(0);
            } else {
                let n = u8::try_from(v.data.len())
                    .ok()
                    .filter(|&n| n != 0)
                    .ok_or_else(too_long)?;
                out.push(n);
                out.extend_from_slice(&v.data);
            }
        }
        TypeInfo::ShortLen { .. } => {
            if v.null {
                out.extend_from_slice(&u16::MAX.to_le_bytes());
            } else {
                let n = u16::try_from(v.data.len())
                    .ok()
                    .filter(|&n| n != u16::MAX)
                    .ok_or_else(too_long)?;
                out.extend_from_slice(&n.to_le_bytes());
                out.extend_from_slice(&v.data);
            }
        }
        TypeInfo::LongLen { .. } => match ctx {
            ValueContext::Row => {
                if v.null {
                    out.push(0);
                } else {
                    // Text pointer (without the trailing 8-byte timestamp) and timestamp.
                    let ptr = if v.text_ptr.len() >= 8 {
                        v.text_ptr.clone()
                    } else {
                        let mut p = vec![0u8; 16];
                        p.extend_from_slice(&[0u8; 8]);
                        p
                    };
                    let ptr_len = ptr.len() - 8;
                    out.push(u8::try_from(ptr_len).map_err(|_| too_long())?);
                    out.extend_from_slice(&ptr);
                    let n = u32::try_from(v.data.len()).map_err(|_| too_long())?;
                    out.extend_from_slice(&n.to_le_bytes());
                    out.extend_from_slice(&v.data);
                }
            }
            ValueContext::Param => {
                if v.null {
                    out.extend_from_slice(&u32::MAX.to_le_bytes());
                } else {
                    let n = u32::try_from(v.data.len()).map_err(|_| too_long())?;
                    out.extend_from_slice(&n.to_le_bytes());
                    out.extend_from_slice(&v.data);
                }
            }
        },
        TypeInfo::Variant { .. } => {
            if v.null {
                out.extend_from_slice(&0u32.to_le_bytes());
            } else {
                let n = u32::try_from(v.data.len()).map_err(|_| too_long())?;
                out.extend_from_slice(&n.to_le_bytes());
                out.extend_from_slice(&v.data);
            }
        }
        TypeInfo::Xml { .. } => return Err(CodecError::invalid(0, "xml is PLP")),
    }
    Ok(())
}

/// Readable rendering of a value for telemetry and matching: text types are decoded,
/// integers printed, everything else as hexadecimal. `None` for NULL.
pub fn render_value(t: &TypeInfo, v: &RawValue) -> Option<String> {
    if v.null {
        return None;
    }
    let d = &v.data;
    Some(match t.code() {
        code::NVARCHAR | code::NCHAR | code::NTEXT | code::XML => ucs2::decode_lossy(d),
        code::BIGVARCHAR | code::BIGCHAR | code::TEXT | code::CHAR | code::VARCHAR => {
            d.iter().map(|&b| char::from(b)).collect()
        }
        code::INT1 | code::BIT | code::BITN if d.len() == 1 => d[0].to_string(),
        code::INT2 | code::INTN if d.len() == 2 => i16::from_le_bytes([d[0], d[1]]).to_string(),
        code::INT4 | code::INTN if d.len() == 4 => {
            i32::from_le_bytes([d[0], d[1], d[2], d[3]]).to_string()
        }
        code::INT8 | code::INTN if d.len() == 8 => {
            let mut b = [0u8; 8];
            b.copy_from_slice(d);
            i64::from_le_bytes(b).to_string()
        }
        code::INTN if d.len() == 1 => d[0].to_string(),
        _ => match super::values::render(t, d) {
            Some(s) => s,
            None => format!("0x{}", hex::encode(d)),
        },
    })
}

/// A column description in `COLMETADATA`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColumnDef {
    /// User type (4 bytes from 7.2, 2 before).
    pub user_type: u32,
    /// Column flags.
    pub flags: u16,
    /// Type.
    pub type_info: TypeInfo,
    /// Table name parts (`text`, `ntext`, `image`). Before 7.2 the wire carries one string:
    /// parts are joined with `.` when written and read back as a single part.
    pub table_name: Option<Vec<String>>,
    /// Column name.
    pub name: String,
}

pub(crate) fn parse_column(
    c: &mut Cursor<'_>,
    wide_user_type: bool,
) -> Result<ColumnDef, CodecError> {
    let user_type = if wide_user_type {
        c.u32_le()?
    } else {
        u32::from(c.u16_le()?)
    };
    let flags = c.u16_le()?;
    let type_info = parse_type_info(c)?;
    // MS-TDS: `NumParts 1*PartName` from 7.2 on, one `US_VARCHAR` before. The version that
    // widens the user type is the one that changed this.
    let table_name = if !type_info.has_table_name() {
        None
    } else if wide_user_type {
        let parts = c.u8()?;
        let mut v = Vec::new();
        for _ in 0..parts {
            v.push(us_varchar(c)?);
        }
        Some(v)
    } else {
        let name = us_varchar(c)?;
        Some(if name.is_empty() {
            Vec::new()
        } else {
            vec![name]
        })
    };
    let name = b_varchar(c)?;
    Ok(ColumnDef {
        user_type,
        flags,
        type_info,
        table_name,
        name,
    })
}

pub(crate) fn encode_column(
    col: &ColumnDef,
    wide_user_type: bool,
    out: &mut Vec<u8>,
) -> Result<(), CodecError> {
    if wide_user_type {
        out.extend_from_slice(&col.user_type.to_le_bytes());
    } else {
        let u = u16::try_from(col.user_type)
            .map_err(|_| CodecError::Limit("user type above 65535 before 7.2".into()))?;
        out.extend_from_slice(&u.to_le_bytes());
    }
    out.extend_from_slice(&col.flags.to_le_bytes());
    encode_type_info(&col.type_info, out)?;
    if col.type_info.has_table_name() {
        let parts = col.table_name.as_deref().unwrap_or_default();
        if wide_user_type {
            let n =
                u8::try_from(parts.len()).map_err(|_| CodecError::Limit("table parts".into()))?;
            out.push(n);
            for p in parts {
                put_us_varchar(out, p)?;
            }
        } else {
            put_us_varchar(out, &parts.join("."))?;
        }
    }
    put_b_varchar(out, &col.name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rt(t: &TypeInfo, v: &RawValue, ctx: ValueContext) {
        let mut ti = Vec::new();
        encode_type_info(t, &mut ti).expect("type");
        let parsed = parse_type_info(&mut Cursor::new(&ti)).expect("parse type");
        assert_eq!(&parsed, t);
        let mut vb = Vec::new();
        encode_value(t, v, ctx, &mut vb).expect("value");
        let mut c = Cursor::new(&vb);
        let back = parse_value(&mut c, t, ctx, 1 << 20).expect("parse value");
        assert!(c.is_empty());
        assert_eq!(back.null, v.null);
        assert_eq!(back.data, v.data);
    }

    #[test]
    fn round_trips() {
        let coll = Some([0x09, 0x04, 0xD0, 0x00, 0x34]);
        rt(
            &TypeInfo::Fixed { ty: code::INT4 },
            &RawValue::new(vec![1, 0, 0, 0]),
            ValueContext::Row,
        );
        rt(
            &TypeInfo::ByteLen {
                ty: code::INTN,
                len: 4,
            },
            &RawValue::null(),
            ValueContext::Row,
        );
        rt(
            &TypeInfo::ByteLen {
                ty: code::INTN,
                len: 8,
            },
            &RawValue::new(vec![7; 8]),
            ValueContext::Param,
        );
        rt(
            &TypeInfo::ShortLen {
                ty: code::NVARCHAR,
                len: 256,
                collation: coll,
            },
            &RawValue::new(ucs2::encode("x")),
            ValueContext::Row,
        );
        rt(
            &TypeInfo::ShortLen {
                ty: code::NVARCHAR,
                len: PLP_MARKER,
                collation: coll,
            },
            &RawValue::new(ucs2::encode("long")),
            ValueContext::Param,
        );
        rt(
            &TypeInfo::ShortLen {
                ty: code::NVARCHAR,
                len: PLP_MARKER,
                collation: coll,
            },
            &RawValue::null(),
            ValueContext::Param,
        );
        rt(
            &TypeInfo::ShortLen {
                ty: code::BIGVARBINARY,
                len: 16,
                collation: None,
            },
            &RawValue::null(),
            ValueContext::Row,
        );
        rt(
            &TypeInfo::LongLen {
                ty: code::NTEXT,
                len: 0x7FFF_FFFF,
                collation: coll,
            },
            &RawValue::new(vec![1, 0]),
            ValueContext::Param,
        );
        rt(
            &TypeInfo::LongLen {
                ty: code::IMAGE,
                len: 0x7FFF_FFFF,
                collation: None,
            },
            &RawValue::new(vec![1, 2, 3]),
            ValueContext::Row,
        );
        rt(
            &TypeInfo::Variant { len: 8009 },
            &RawValue::new(vec![0x38, 0, 1, 0, 0, 0]),
            ValueContext::Row,
        );
        rt(
            &TypeInfo::Scaled {
                ty: code::DATETIME2N,
                scale: 7,
            },
            &RawValue::new(vec![0; 8]),
            ValueContext::Row,
        );
        rt(
            &TypeInfo::Xml { schema: None },
            &RawValue::new(b"<a/>".to_vec()),
            ValueContext::Param,
        );
    }

    #[test]
    fn known_answer_nvarchar_param_value() {
        let t = TypeInfo::ShortLen {
            ty: code::NVARCHAR,
            len: 8000,
            collation: Some([0; 5]),
        };
        let mut out = Vec::new();
        encode_value(
            &t,
            &RawValue::new(ucs2::encode("ab")),
            ValueContext::Param,
            &mut out,
        )
        .expect("encodes");
        assert_eq!(out, vec![4, 0, b'a', 0, b'b', 0]);
        assert_eq!(
            render_value(&t, &RawValue::new(ucs2::encode("ab"))).as_deref(),
            Some("ab")
        );
    }

    #[test]
    fn rejects_bad_input() {
        assert!(parse_type_info(&mut Cursor::new(&[code::UDT])).is_err());
        assert!(parse_type_info(&mut Cursor::new(&[code::TIMEN, 9])).is_err());
        let t = TypeInfo::ShortLen {
            ty: code::BIGVARBINARY,
            len: 10,
            collation: None,
        };
        assert!(
            parse_value(
                &mut Cursor::new(&[0x10, 0x00, 1]),
                &t,
                ValueContext::Row,
                100
            )
            .is_err()
        );
        assert!(parse_value(&mut Cursor::new(&[0x10, 0x00]), &t, ValueContext::Row, 4).is_err());
        let plp = TypeInfo::ShortLen {
            ty: code::BIGVARBINARY,
            len: PLP_MARKER,
            collation: None,
        };
        let mut b = 100u64.to_le_bytes().to_vec();
        b.extend_from_slice(&100u32.to_le_bytes());
        assert!(parse_value(&mut Cursor::new(&b), &plp, ValueContext::Param, 10).is_err());
    }
}
