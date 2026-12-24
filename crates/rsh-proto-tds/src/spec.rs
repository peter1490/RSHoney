//! Declarative token streams: what a persona or a recorded-exchange descriptor says the
//! server sends, and their rendering to bytes.
//!
//! A response is a list of [`TokenSpec`]s. Structured entries (`env_change`, `error`,
//! `col_metadata`, `row`, `done`…) are encoded by the engine, so templated values keep every
//! length field right. `raw` entries are replayed byte for byte, with optional fixed-width
//! substitutions at declared offsets. `login_ack`, `feature_ext_ack` and `fed_auth_info` are
//! placeholders filled from the login state.

use rsh_base::Env;
use serde::{Deserialize, Serialize};

use crate::codec::token::{MessageToken, TokenWriter, is_wide, tok};
use crate::codec::types::{ColumnDef, RawValue, TypeInfo, code};
use crate::codec::{CodecError, cp1252, parse_hex, ucs2};
use crate::template::{Template, Vars};

/// Bytes written as hexadecimal in YAML or JSON.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HexBytes(pub Vec<u8>);

impl Serialize for HexBytes {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for HexBytes {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        parse_hex(&s)
            .map(HexBytes)
            .map_err(serde::de::Error::custom)
    }
}

/// Exactly five bytes (a collation), as hexadecimal.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Collation(pub [u8; 5]);

impl Serialize for Collation {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(self.0))
    }
}

impl<'de> Deserialize<'de> for Collation {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        let v = parse_hex(&s).map_err(serde::de::Error::custom)?;
        let a: [u8; 5] = v
            .try_into()
            .map_err(|_| serde::de::Error::custom("a collation is exactly 5 bytes"))?;
        Ok(Collation(a))
    }
}

/// A token in a declared response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum TokenSpec {
    /// `ENVCHANGE` with text values.
    EnvChange(EnvChangeSpec),
    /// `ENVCHANGE` with byte values (collation, transactions, reset acknowledgement).
    EnvChangeBytes(EnvChangeBytesSpec),
    /// `INFO`.
    Info(MessageSpec),
    /// `ERROR`.
    Error(MessageSpec),
    /// `LOGINACK` built from `login.login_ack` and the negotiated version.
    LoginAck,
    /// `FEATUREEXTACK` for the features the client requested and the persona acknowledges.
    /// Omitted when there is nothing to acknowledge.
    FeatureExtAck,
    /// `FEDAUTHINFO` from `login.fedauth`.
    FedAuthInfo,
    /// `DONE`.
    Done(DoneSpec),
    /// `DONEPROC`.
    DoneProc(DoneSpec),
    /// `DONEINPROC`.
    DoneInProc(DoneSpec),
    /// `COLMETADATA`.
    ColMetadata(ColMetadataSpec),
    /// `ROW` for the preceding `col_metadata`.
    Row(Vec<ValueSpec>),
    /// `RETURNSTATUS`.
    ReturnStatus(i32),
    /// `RETURNVALUE` of an output parameter.
    ReturnValue(ReturnValueSpec),
    /// Bytes replayed as they are, with fixed-width substitutions.
    Raw(RawSpec),
    /// Tokens sent only when the login record asked for something (no `when` inside).
    When(WhenSpec),
}

/// An output parameter handed back by a procedure.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReturnValueSpec {
    /// Parameter ordinal.
    #[serde(default)]
    pub ordinal: u16,
    /// Parameter name.
    #[serde(default)]
    pub name: Template,
    /// Status (1: an output parameter).
    pub status: u8,
    /// Flags of its type description.
    pub flags: u16,
    /// Type.
    pub sql_type: SqlType,
    /// Value.
    pub value: ValueSpec,
}

/// Tokens under a condition on what the client asked for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WhenSpec {
    /// The condition (`if` in YAML).
    #[serde(rename = "if")]
    pub condition: Condition,
    /// The tokens sent when it holds.
    pub tokens: Vec<TokenSpec>,
}

/// What a `when` token asks about the login record and what was negotiated from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Condition {
    /// It names a language.
    LanguageRequested,
    /// The packet size it asks for is not this one.
    RequestedPacketSizeNot(u32),
    /// The negotiated protocol version is below TDS 7.2.
    BeforeTds72,
    /// The negotiated protocol version is TDS 7.2 or later.
    Tds72,
}

impl Condition {
    fn holds(self, vars: &Vars, tds_version: u32) -> bool {
        match self {
            Condition::BeforeTds72 => !is_wide(tds_version),
            Condition::Tds72 => is_wide(tds_version),
            Condition::LanguageRequested => !vars.requested_language.is_empty(),
            Condition::RequestedPacketSizeNot(n) => {
                !vars.requested_packet_size.is_empty()
                    && vars.requested_packet_size != n.to_string()
            }
        }
    }
}

/// Text-valued environment change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvChangeSpec {
    /// Change type.
    #[serde(rename = "type")]
    pub ty: u8,
    /// New value.
    pub new: Template,
    /// Old value.
    pub old: Template,
}

/// A byte value in an environment change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum BytesSpec {
    /// Fixed bytes.
    Hex(HexBytes),
    /// The current transaction descriptor (eight bytes, little-endian); empty if none.
    Transaction,
    /// No bytes.
    Empty,
}

/// Byte-valued environment change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvChangeBytesSpec {
    /// Change type.
    #[serde(rename = "type")]
    pub ty: u8,
    /// New value.
    pub new: BytesSpec,
    /// Old value.
    pub old: BytesSpec,
}

/// `INFO` / `ERROR` fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageSpec {
    /// Message number.
    pub number: i32,
    /// State.
    pub state: u8,
    /// Class (severity).
    pub class: u8,
    /// Text.
    pub message: Template,
    /// Server name.
    pub server: Template,
    /// Procedure name.
    pub procedure: Template,
    /// Line number.
    pub line: i32,
}

/// `DONE` family fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoneSpec {
    /// Status bits.
    pub status: u16,
    /// Current command.
    pub curcmd: u16,
    /// Row count.
    pub rowcount: u64,
}

/// Column list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ColMetadataSpec {
    /// Columns in order.
    pub columns: Vec<ColumnSpec>,
}

/// One column.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ColumnSpec {
    /// Column name.
    pub name: Template,
    /// User type (0 when the column is not of a user-defined type).
    #[serde(default)]
    pub user_type: u32,
    /// Column flags.
    pub flags: u16,
    /// Type.
    pub sql_type: SqlType,
    /// Base table of a `text`, `ntext` or `image` column, as name parts from the outermost
    /// (database, schema, table). Sent as separate parts from TDS 7.2 and joined with `.`
    /// before. Empty sends an empty name; other types take none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub table_name: Vec<Template>,
}

/// Column types the descriptor can declare (YAML keys are the lower-case names, with
/// `nvarchar_max`, `varchar_max` and `varbinary_max` for the `MAX` types).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum SqlType {
    /// `tinyint` (fixed).
    Int1,
    /// `smallint` (fixed).
    Int2,
    /// `int` (fixed).
    Int4,
    /// `bigint` (fixed).
    Int8,
    /// `bit` (fixed).
    Bit,
    /// `float` (fixed).
    Flt8,
    /// `datetime` (fixed).
    Datetime,
    /// Nullable integer of `len` bytes (1, 2, 4, 8).
    IntN {
        /// Width.
        len: u8,
    },
    /// Nullable bit.
    BitN,
    /// Nullable float of `len` bytes (4, 8).
    FltN {
        /// Width.
        len: u8,
    },
    /// `uniqueidentifier`.
    Guid,
    /// Nullable `datetime` of `len` bytes (4, 8).
    DatetimN {
        /// Width.
        len: u8,
    },
    /// `nvarchar(n)`; `len` in bytes.
    NVarChar {
        /// Maximum length in bytes.
        len: u16,
        /// Collation.
        collation: Collation,
    },
    /// `nchar(n)`; `len` in bytes.
    NChar {
        /// Length in bytes.
        len: u16,
        /// Collation.
        collation: Collation,
    },
    /// `varchar(n)`.
    VarChar {
        /// Maximum length in bytes.
        len: u16,
        /// Collation.
        collation: Collation,
    },
    /// `char(n)`.
    Char {
        /// Length in bytes.
        len: u16,
        /// Collation.
        collation: Collation,
    },
    /// `nvarchar(max)`.
    #[serde(rename = "nvarchar_max")]
    NVarCharMax {
        /// Collation.
        collation: Collation,
    },
    /// `varchar(max)`.
    #[serde(rename = "varchar_max")]
    VarCharMax {
        /// Collation.
        collation: Collation,
    },
    /// `varbinary(n)`.
    VarBinary {
        /// Maximum length.
        len: u16,
    },
    /// `binary(n)`.
    Binary {
        /// Length.
        len: u16,
    },
    /// `varbinary(max)`.
    #[serde(rename = "varbinary_max")]
    VarBinaryMax,
    /// `sql_variant`.
    Variant {
        /// Maximum length.
        len: u32,
    },
    /// `real` (fixed).
    Flt4,
    /// `money` (fixed).
    Money,
    /// `smallmoney` (fixed).
    SmallMoney,
    /// `smalldatetime` (fixed).
    SmallDatetime,
    /// Nullable money of `len` bytes (4: `smallmoney`, 8: `money`).
    MoneyN {
        /// Width.
        len: u8,
    },
    /// `decimal(precision, scale)`.
    Decimal {
        /// Precision (1–38).
        precision: u8,
        /// Scale (0–precision).
        scale: u8,
    },
    /// `numeric(precision, scale)`.
    Numeric {
        /// Precision (1–38).
        precision: u8,
        /// Scale (0–precision).
        scale: u8,
    },
    /// `date`.
    Date,
    /// `time(scale)`.
    Time {
        /// Fractional-second scale (0–7).
        scale: u8,
    },
    /// `datetime2(scale)`.
    DateTime2 {
        /// Fractional-second scale (0–7).
        scale: u8,
    },
    /// `datetimeoffset(scale)`.
    DateTimeOffset {
        /// Fractional-second scale (0–7).
        scale: u8,
    },
    /// `xml` without a schema collection.
    Xml,
    /// `text` (see [`ColumnSpec::table_name`]).
    Text {
        /// Declared maximum length.
        len: u32,
        /// Collation.
        collation: Collation,
    },
    /// `ntext`.
    NText {
        /// Declared maximum length.
        len: u32,
        /// Collation.
        collation: Collation,
    },
    /// `image`.
    Image {
        /// Declared maximum length.
        len: u32,
    },
    /// Any `TYPE_INFO`, given as raw bytes.
    Raw(HexBytes),
}

/// Bytes of a `decimal` / `numeric` value (sign included) for a precision.
fn decimal_len(precision: u8) -> Result<u8, CodecError> {
    Ok(match precision {
        1..=9 => 5,
        10..=19 => 9,
        20..=28 => 13,
        29..=38 => 17,
        _ => {
            return Err(CodecError::Limit(format!(
                "precision {precision} outside 1..=38"
            )));
        }
    })
}

fn checked_scale(scale: u8) -> Result<u8, CodecError> {
    if scale > 7 {
        return Err(CodecError::Limit(format!("scale {scale} outside 0..=7")));
    }
    Ok(scale)
}

impl SqlType {
    /// The wire type description.
    pub fn type_info(&self) -> Result<TypeInfo, CodecError> {
        use crate::codec::types::PLP_MARKER;
        Ok(match self {
            SqlType::Int1 => TypeInfo::Fixed { ty: code::INT1 },
            SqlType::Int2 => TypeInfo::Fixed { ty: code::INT2 },
            SqlType::Int4 => TypeInfo::Fixed { ty: code::INT4 },
            SqlType::Int8 => TypeInfo::Fixed { ty: code::INT8 },
            SqlType::Bit => TypeInfo::Fixed { ty: code::BIT },
            SqlType::Flt8 => TypeInfo::Fixed { ty: code::FLT8 },
            SqlType::Datetime => TypeInfo::Fixed { ty: code::DATETIME },
            SqlType::IntN { len } => TypeInfo::ByteLen {
                ty: code::INTN,
                len: *len,
            },
            SqlType::BitN => TypeInfo::ByteLen {
                ty: code::BITN,
                len: 1,
            },
            SqlType::FltN { len } => TypeInfo::ByteLen {
                ty: code::FLTN,
                len: *len,
            },
            SqlType::Guid => TypeInfo::ByteLen {
                ty: code::GUID,
                len: 16,
            },
            SqlType::DatetimN { len } => TypeInfo::ByteLen {
                ty: code::DATETIMN,
                len: *len,
            },
            SqlType::NVarChar { len, collation } => TypeInfo::ShortLen {
                ty: code::NVARCHAR,
                len: *len,
                collation: Some(collation.0),
            },
            SqlType::NChar { len, collation } => TypeInfo::ShortLen {
                ty: code::NCHAR,
                len: *len,
                collation: Some(collation.0),
            },
            SqlType::VarChar { len, collation } => TypeInfo::ShortLen {
                ty: code::BIGVARCHAR,
                len: *len,
                collation: Some(collation.0),
            },
            SqlType::Char { len, collation } => TypeInfo::ShortLen {
                ty: code::BIGCHAR,
                len: *len,
                collation: Some(collation.0),
            },
            SqlType::NVarCharMax { collation } => TypeInfo::ShortLen {
                ty: code::NVARCHAR,
                len: PLP_MARKER,
                collation: Some(collation.0),
            },
            SqlType::VarCharMax { collation } => TypeInfo::ShortLen {
                ty: code::BIGVARCHAR,
                len: PLP_MARKER,
                collation: Some(collation.0),
            },
            SqlType::VarBinary { len } => TypeInfo::ShortLen {
                ty: code::BIGVARBINARY,
                len: *len,
                collation: None,
            },
            SqlType::Binary { len } => TypeInfo::ShortLen {
                ty: code::BIGBINARY,
                len: *len,
                collation: None,
            },
            SqlType::VarBinaryMax => TypeInfo::ShortLen {
                ty: code::BIGVARBINARY,
                len: PLP_MARKER,
                collation: None,
            },
            SqlType::Variant { len } => TypeInfo::Variant { len: *len },
            SqlType::Flt4 => TypeInfo::Fixed { ty: code::FLT4 },
            SqlType::Money => TypeInfo::Fixed { ty: code::MONEY },
            SqlType::SmallMoney => TypeInfo::Fixed { ty: code::MONEY4 },
            SqlType::SmallDatetime => TypeInfo::Fixed { ty: code::DATETIM4 },
            SqlType::MoneyN { len } => TypeInfo::ByteLen {
                ty: code::MONEYN,
                len: *len,
            },
            SqlType::Decimal { precision, scale } | SqlType::Numeric { precision, scale } => {
                if scale > precision {
                    return Err(CodecError::Limit(format!(
                        "scale {scale} above precision {precision}"
                    )));
                }
                TypeInfo::Decimal {
                    ty: if matches!(self, SqlType::Decimal { .. }) {
                        code::DECIMALN
                    } else {
                        code::NUMERICN
                    },
                    len: decimal_len(*precision)?,
                    precision: *precision,
                    scale: *scale,
                }
            }
            SqlType::Date => TypeInfo::Date,
            SqlType::Time { scale } => TypeInfo::Scaled {
                ty: code::TIMEN,
                scale: checked_scale(*scale)?,
            },
            SqlType::DateTime2 { scale } => TypeInfo::Scaled {
                ty: code::DATETIME2N,
                scale: checked_scale(*scale)?,
            },
            SqlType::DateTimeOffset { scale } => TypeInfo::Scaled {
                ty: code::DATETIMEOFFSETN,
                scale: checked_scale(*scale)?,
            },
            SqlType::Xml => TypeInfo::Xml { schema: None },
            SqlType::Text { len, collation } => TypeInfo::LongLen {
                ty: code::TEXT,
                len: *len,
                collation: Some(collation.0),
            },
            SqlType::NText { len, collation } => TypeInfo::LongLen {
                ty: code::NTEXT,
                len: *len,
                collation: Some(collation.0),
            },
            SqlType::Image { len } => TypeInfo::LongLen {
                ty: code::IMAGE,
                len: *len,
                collation: None,
            },
            SqlType::Raw(h) => {
                let mut c = crate::codec::Cursor::new(&h.0);
                let t = crate::codec::types::parse_type_info(&mut c)?;
                if !c.is_empty() {
                    return Err(CodecError::invalid(
                        c.pos(),
                        "trailing bytes after TYPE_INFO",
                    ));
                }
                t
            }
        })
    }
}

/// A value in a declared row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ValueSpec {
    /// NULL (`~` in YAML).
    Null(()),
    /// An integer, encoded for the column type.
    Int(i64),
    /// Text (a template), encoded for the column type.
    Text(Template),
    /// The value bytes without their length prefix.
    Hex {
        /// Hexadecimal bytes.
        hex: HexBytes,
    },
    /// A `sql_variant` holding an `nvarchar`.
    VariantNVarChar {
        /// The variant.
        variant_nvarchar: VariantText,
    },
}

/// `sql_variant` content of base type `nvarchar`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VariantText {
    /// Text.
    pub text: Template,
    /// Collation.
    pub collation: Collation,
    /// Declared maximum length in bytes.
    pub max_len: u16,
}

/// Raw bytes with substitutions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawSpec {
    /// The recorded bytes.
    pub hex: HexBytes,
    /// Values written over the recorded bytes, each at a fixed offset and width.
    #[serde(default)]
    pub substitutions: Vec<Substitution>,
}

/// A fixed-width substitution in raw bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Substitution {
    /// Offset in the recorded bytes.
    pub offset: usize,
    /// Encoding and width.
    pub encoding: SubstEncoding,
    /// Value (a template; integers are parsed from the rendered text).
    pub value: Template,
}

/// Encoding of a substitution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SubstEncoding {
    /// One byte.
    U8,
    /// Two bytes, little-endian.
    U16Le,
    /// Two bytes, big-endian.
    U16Be,
    /// Four bytes, little-endian.
    U32Le,
    /// Eight bytes, little-endian.
    U64Le,
    /// UTF-16LE text, padded with spaces or truncated to `chars` code units.
    Utf16Fixed {
        /// Width in code units.
        chars: usize,
    },
}

impl SubstEncoding {
    fn width(&self) -> usize {
        match self {
            SubstEncoding::U8 => 1,
            SubstEncoding::U16Le | SubstEncoding::U16Be => 2,
            SubstEncoding::U32Le => 4,
            SubstEncoding::U64Le => 8,
            SubstEncoding::Utf16Fixed { chars } => chars.saturating_mul(2),
        }
    }
}

/// A declared response that cannot be rendered.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("cannot render token {index}: {reason}")]
pub struct RenderError {
    /// Position of the token in its list.
    pub index: usize,
    /// What went wrong.
    pub reason: String,
}

/// Login-acknowledgement data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginAckData {
    /// Interface byte.
    pub interface: u8,
    /// Negotiated version.
    pub tds_version: u32,
    /// Program name.
    pub prog_name: String,
    /// Program version.
    pub prog_version: [u8; 4],
}

/// Everything a declared response may refer to.
pub struct RenderCtx<'a> {
    /// Template values.
    pub vars: &'a Vars,
    /// Randomness and time.
    pub env: &'a dyn Env,
    /// Negotiated protocol version (field widths).
    pub tds_version: u32,
    /// `LOGINACK` content.
    pub login_ack: Option<&'a LoginAckData>,
    /// Feature acknowledgements to send.
    pub feature_acks: &'a [(u8, Vec<u8>)],
    /// STS URL and SPN for `FEDAUTHINFO`.
    pub fed_auth_info: Option<(&'a str, &'a str)>,
    /// Current transaction descriptor.
    pub transaction: Option<u64>,
}

fn int_bytes(v: i64, width: usize) -> Option<Vec<u8>> {
    let b = v.to_le_bytes();
    let fits = match width {
        1 => (0..=255).contains(&v),
        2 => i16::try_from(v).is_ok(),
        4 => i32::try_from(v).is_ok(),
        8 => true,
        _ => false,
    };
    fits.then(|| b[..width].to_vec())
}

fn encode_value_spec(
    t: &TypeInfo,
    v: &ValueSpec,
    vars: &Vars,
    env: &dyn Env,
) -> Result<RawValue, String> {
    match v {
        ValueSpec::Null(()) => Ok(RawValue::null()),
        ValueSpec::Hex { hex } => Ok(RawValue::new(hex.0.clone())),
        ValueSpec::VariantNVarChar {
            variant_nvarchar: vt,
        } => {
            if !matches!(t, TypeInfo::Variant { .. }) {
                return Err("variant value in a non-variant column".into());
            }
            let mut d = vec![code::NVARCHAR, 7];
            d.extend_from_slice(&vt.collation.0);
            d.extend_from_slice(&vt.max_len.to_le_bytes());
            d.extend_from_slice(&ucs2::encode(&vt.text.render(vars, env)));
            Ok(RawValue::new(d))
        }
        ValueSpec::Int(i) => encode_int(t, *i),
        ValueSpec::Text(tpl) => {
            let s = tpl.render(vars, env);
            match t.code() {
                code::NVARCHAR | code::NCHAR | code::NTEXT => Ok(RawValue::new(ucs2::encode(&s))),
                code::BIGVARCHAR | code::BIGCHAR | code::TEXT => {
                    Ok(RawValue::new(cp1252::encode(&s)))
                }
                code::BIGVARBINARY | code::BIGBINARY | code::IMAGE => {
                    Ok(RawValue::new(s.into_bytes()))
                }
                code::XML => Ok(RawValue::new(ucs2::encode(&s))),
                _ => match crate::codec::values::encode_text(t, &s) {
                    Some(b) => Ok(RawValue::new(b)),
                    None => {
                        let i: i64 = s
                            .trim()
                            .parse()
                            .map_err(|_| format!("`{s}` is not a value for this column"))?;
                        encode_int(t, i)
                    }
                },
            }
        }
    }
}

fn encode_int(t: &TypeInfo, i: i64) -> Result<RawValue, String> {
    let bad = || format!("integer {i} does not fit the column type");
    let bytes = match t {
        TypeInfo::Fixed { ty } => match *ty {
            code::INT1 | code::BIT => int_bytes(i, 1),
            code::INT2 => int_bytes(i, 2),
            code::INT4 => int_bytes(i, 4),
            code::INT8 => int_bytes(i, 8),
            code::FLT8 => Some((i as f64).to_le_bytes().to_vec()),
            code::FLT4 => Some((i as f32).to_le_bytes().to_vec()),
            code::MONEY | code::MONEY4 => {
                crate::codec::values::encode_text(&TypeInfo::Fixed { ty: *ty }, &i.to_string())
            }
            _ => None,
        },
        TypeInfo::Decimal { .. } => crate::codec::values::encode_text(t, &i.to_string()),
        TypeInfo::ByteLen { ty, len } => match *ty {
            code::INTN | code::BITN => int_bytes(i, usize::from(*len)),
            code::FLTN if *len == 8 => Some((i as f64).to_le_bytes().to_vec()),
            code::FLTN if *len == 4 => Some((i as f32).to_le_bytes().to_vec()),
            code::MONEYN => crate::codec::values::encode_text(t, &i.to_string()),
            _ => None,
        },
        TypeInfo::ShortLen { ty, .. } => match *ty {
            code::NVARCHAR | code::NCHAR => Some(ucs2::encode(&i.to_string())),
            code::BIGVARCHAR | code::BIGCHAR => Some(i.to_string().into_bytes()),
            _ => None,
        },
        _ => None,
    };
    bytes.map(RawValue::new).ok_or_else(bad)
}

fn render_message(m: &MessageSpec, vars: &Vars, env: &dyn Env) -> MessageToken {
    MessageToken {
        number: m.number,
        state: m.state,
        class: m.class,
        message: m.message.render(vars, env),
        server: m.server.render(vars, env),
        procedure: m.procedure.render(vars, env),
        line: m.line,
    }
}

fn bytes_of(b: &BytesSpec, tx: Option<u64>) -> Vec<u8> {
    match b {
        BytesSpec::Hex(h) => h.0.clone(),
        BytesSpec::Transaction => tx.map(|t| t.to_le_bytes().to_vec()).unwrap_or_default(),
        BytesSpec::Empty => Vec::new(),
    }
}

fn columns(spec: &ColMetadataSpec, vars: &Vars, env: &dyn Env) -> Result<Vec<ColumnDef>, String> {
    spec.columns
        .iter()
        .map(|c| {
            let type_info = c.sql_type.type_info().map_err(|e| e.to_string())?;
            let table_name = type_info.has_table_name().then(|| {
                c.table_name
                    .iter()
                    .map(|part| part.render(vars, env))
                    .collect()
            });
            Ok(ColumnDef {
                user_type: c.user_type,
                flags: c.flags,
                type_info,
                table_name,
                name: c.name.render(vars, env),
            })
        })
        .collect()
}

fn substitute(raw: &RawSpec, vars: &Vars, env: &dyn Env) -> Result<Vec<u8>, String> {
    let mut out = raw.hex.0.clone();
    for s in &raw.substitutions {
        let text = s.value.render(vars, env);
        let int = || -> Result<u64, String> {
            text.trim()
                .parse::<u64>()
                .map_err(|_| format!("`{text}` is not an unsigned integer"))
        };
        let bytes: Vec<u8> = match &s.encoding {
            SubstEncoding::U8 => vec![u8::try_from(int()?).map_err(|e| e.to_string())?],
            SubstEncoding::U16Le => u16::try_from(int()?)
                .map_err(|e| e.to_string())?
                .to_le_bytes()
                .to_vec(),
            SubstEncoding::U16Be => u16::try_from(int()?)
                .map_err(|e| e.to_string())?
                .to_be_bytes()
                .to_vec(),
            SubstEncoding::U32Le => u32::try_from(int()?)
                .map_err(|e| e.to_string())?
                .to_le_bytes()
                .to_vec(),
            SubstEncoding::U64Le => int()?.to_le_bytes().to_vec(),
            SubstEncoding::Utf16Fixed { chars } => {
                let mut t = ucs2::truncate_units(&text, *chars);
                while ucs2::units(&t) < *chars {
                    t.push(' ');
                }
                ucs2::encode(&t)
            }
        };
        let end = s.offset.saturating_add(bytes.len());
        let slot = out
            .get_mut(s.offset..end)
            .ok_or_else(|| format!("substitution at {} outside the recorded bytes", s.offset))?;
        slot.copy_from_slice(&bytes);
    }
    Ok(out)
}

/// Renders a declared response.
pub fn render(specs: &[TokenSpec], ctx: &RenderCtx<'_>) -> Result<Vec<u8>, RenderError> {
    let mut w = TokenWriter::new(ctx.tds_version);
    let mut cols: Option<Vec<ColumnDef>> = None;
    // A `when` whose condition holds contributes its tokens at its place.
    let chosen = specs.iter().enumerate().flat_map(|(index, spec)| {
        let inner: &[TokenSpec] = match spec {
            TokenSpec::When(w) if w.condition.holds(ctx.vars, ctx.tds_version) => &w.tokens,
            TokenSpec::When(_) => &[],
            other => std::slice::from_ref(other),
        };
        inner.iter().map(move |s| (index, s))
    });
    for (index, spec) in chosen {
        let fail = |reason: String| RenderError { index, reason };
        let codec = |e: CodecError| RenderError {
            index,
            reason: e.to_string(),
        };
        match spec {
            TokenSpec::EnvChange(e) => w
                .env_change_text(
                    e.ty,
                    &e.new.render(ctx.vars, ctx.env),
                    &e.old.render(ctx.vars, ctx.env),
                )
                .map_err(codec)?,
            TokenSpec::EnvChangeBytes(e) => w
                .env_change_bytes(
                    e.ty,
                    &bytes_of(&e.new, ctx.transaction),
                    &bytes_of(&e.old, ctx.transaction),
                )
                .map_err(codec)?,
            TokenSpec::Info(m) => w
                .message(false, &render_message(m, ctx.vars, ctx.env))
                .map_err(codec)?,
            TokenSpec::Error(m) => w
                .message(true, &render_message(m, ctx.vars, ctx.env))
                .map_err(codec)?,
            TokenSpec::LoginAck => {
                let a = ctx
                    .login_ack
                    .ok_or_else(|| fail("login_ack outside a login response".into()))?;
                w.login_ack(a.interface, a.tds_version, &a.prog_name, a.prog_version)
                    .map_err(codec)?;
            }
            TokenSpec::FeatureExtAck => {
                if !ctx.feature_acks.is_empty() {
                    w.feature_ext_ack(ctx.feature_acks).map_err(codec)?;
                }
            }
            TokenSpec::FedAuthInfo => {
                let (sts, spn) = ctx
                    .fed_auth_info
                    .ok_or_else(|| fail("fed_auth_info without login.fedauth".into()))?;
                w.fed_auth_info(sts, spn).map_err(codec)?;
            }
            TokenSpec::Done(d) => w.done(tok::DONE, d.status, d.curcmd, d.rowcount),
            TokenSpec::DoneProc(d) => w.done(tok::DONEPROC, d.status, d.curcmd, d.rowcount),
            TokenSpec::DoneInProc(d) => w.done(tok::DONEINPROC, d.status, d.curcmd, d.rowcount),
            TokenSpec::ColMetadata(c) => {
                let defs = columns(c, ctx.vars, ctx.env).map_err(fail)?;
                w.col_metadata(&defs).map_err(codec)?;
                cols = Some(defs);
            }
            TokenSpec::Row(values) => {
                let defs = cols
                    .as_ref()
                    .ok_or_else(|| fail("row without col_metadata".into()))?;
                if defs.len() != values.len() {
                    return Err(fail(format!(
                        "{} values for {} columns",
                        values.len(),
                        defs.len()
                    )));
                }
                let raw: Vec<RawValue> = defs
                    .iter()
                    .zip(values)
                    .map(|(d, v)| encode_value_spec(&d.type_info, v, ctx.vars, ctx.env))
                    .collect::<Result<_, _>>()
                    .map_err(fail)?;
                w.row(defs, &raw).map_err(codec)?;
            }
            TokenSpec::ReturnStatus(v) => w.return_status(*v),
            TokenSpec::ReturnValue(r) => {
                let type_info = r.sql_type.type_info().map_err(codec)?;
                let value =
                    encode_value_spec(&type_info, &r.value, ctx.vars, ctx.env).map_err(fail)?;
                w.return_value(
                    r.ordinal,
                    &r.name.render(ctx.vars, ctx.env),
                    r.status,
                    r.flags,
                    &type_info,
                    &value,
                )
                .map_err(codec)?;
            }
            TokenSpec::Raw(r) => w.raw(&substitute(r, ctx.vars, ctx.env).map_err(fail)?),
            TokenSpec::When(_) => return Err(fail("`when` inside `when`".into())),
        }
    }
    Ok(w.into_bytes())
}

/// Static checks on a declared response: rows follow metadata with the right arity, types
/// are valid, substitutions fit. Returns the reason for the first problem.
pub fn check(specs: &[TokenSpec]) -> Result<(), String> {
    let mut ncols: Option<usize> = None;
    for (i, s) in specs.iter().enumerate() {
        match s {
            TokenSpec::ColMetadata(c) => {
                for col in &c.columns {
                    let type_info = col
                        .sql_type
                        .type_info()
                        .map_err(|e| format!("token {i}: {e}"))?;
                    if !col.table_name.is_empty() && !type_info.has_table_name() {
                        return Err(format!(
                            "token {i}: table_name on a column that is not text, ntext or image"
                        ));
                    }
                    if col.table_name.len() > usize::from(u8::MAX) {
                        return Err(format!("token {i}: more than 255 table name parts"));
                    }
                }
                ncols = Some(c.columns.len());
            }
            TokenSpec::Row(v) => match ncols {
                Some(n) if n == v.len() => {}
                Some(n) => return Err(format!("token {i}: {} values for {n} columns", v.len())),
                None => return Err(format!("token {i}: row without col_metadata")),
            },
            TokenSpec::ReturnValue(r) => {
                r.sql_type
                    .type_info()
                    .map_err(|e| format!("token {i}: {e}"))?;
            }
            TokenSpec::Raw(r) => {
                for sub in &r.substitutions {
                    let end = sub.offset.saturating_add(sub.encoding.width());
                    if end > r.hex.0.len() {
                        return Err(format!(
                            "token {i}: substitution at {} past the recorded bytes",
                            sub.offset
                        ));
                    }
                }
            }
            TokenSpec::When(w) => {
                if w.tokens.iter().any(|t| matches!(t, TokenSpec::When(_))) {
                    return Err(format!("token {i}: `when` inside `when`"));
                }
                // Each of its lists stands alone: it cannot rely on metadata outside it.
                check(&w.tokens).map_err(|e| format!("token {i}: when: {e}"))?;
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::token::{Token, decode_stream};
    use rsh_base::TestEnv;

    /// A single-byte column carries code page 1252, not Latin-1 and not UTF-8.
    #[test]
    fn single_byte_text_is_windows_1252() {
        let yaml = r#"
- col_metadata:
    columns:
      - { name: "c", flags: 0, sql_type: { varchar: { len: 8, collation: "0904d00034" } } }
- row: [ "\u20ac\u0153\u00e9\u0142" ]
"#;
        let specs: Vec<TokenSpec> = crate::yaml::from_str(yaml).expect("parses");
        let vars = Vars::default();
        let env = TestEnv::default();
        let ctx = RenderCtx {
            vars: &vars,
            env: &env,
            tds_version: 0x7400_0004,
            login_ack: None,
            feature_acks: &[],
            fed_auth_info: None,
            transaction: None,
        };
        let bytes = render(&specs, &ctx).expect("renders");
        // ROW, the length of the value, then one byte for each character.
        assert_eq!(
            &bytes[bytes.len() - 7..],
            &[0xD1, 4, 0, 0x80, 0x9C, 0xE9, b'?']
        );
    }

    #[test]
    fn renders_structured_and_raw() {
        let yaml = r#"
- env_change: { type: 1, new: "{database}", old: "master" }
- col_metadata:
    columns:
      - { name: "", flags: 1, sql_type: { nvarchar: { len: 256, collation: "0904d00034" } } }
      - { name: "spid", flags: 0, sql_type: { intn: { len: 2 } } }
- row: [ "v{spid}", "{spid}" ]
- row: [ ~, 7 ]
- done: { status: 16, curcmd: 193, rowcount: 2 }
- raw:
    hex: "79 00000000"
    substitutions: [ { offset: 1, encoding: u32_le, value: "{spid}" } ]
"#;
        let specs: Vec<TokenSpec> = crate::yaml::from_str(yaml).expect("parses");
        check(&specs).expect("valid");
        let vars = Vars {
            database: "AppDb".into(),
            spid: "57".into(),
            ..Vars::default()
        };
        let env = TestEnv::default();
        let ctx = RenderCtx {
            vars: &vars,
            env: &env,
            tds_version: 0x7400_0004,
            login_ack: None,
            feature_acks: &[],
            fed_auth_info: None,
            transaction: None,
        };
        let bytes = render(&specs, &ctx).expect("renders");
        assert_eq!(&bytes[bytes.len() - 5..], &[0x79, 57, 0, 0, 0]);
        let d = decode_stream(&bytes, 0x7400_0004, 64);
        assert_eq!(d.error, None);
        assert_eq!(d.tokens.len(), 6);
        assert_eq!(d.tokens[0].env_new_text().as_deref(), Some("AppDb"));
        match &d.tokens[2] {
            Token::Row { values, .. } => {
                assert_eq!(values[0].data, ucs2::encode("v57"));
                assert_eq!(values[1].data, vec![57, 0]);
            }
            other => panic!("{other:?}"),
        }
        assert!(render(&[TokenSpec::LoginAck], &ctx).is_err());
    }

    /// MS-TDS `COLMETADATA`: `NumParts 1*PartName` from 7.2, one `US_VARCHAR` before.
    #[test]
    fn table_names_follow_the_protocol_version() {
        let specs: Vec<TokenSpec> = crate::yaml::from_str(
            r#"
- col_metadata:
    columns:
      - { name: "n", flags: 9, sql_type: { image: { len: 16 } }, table_name: ["{database}", t] }
"#,
        )
        .expect("parses");
        check(&specs).expect("valid");
        let vars = Vars {
            database: "d".into(),
            ..Vars::default()
        };
        let env = TestEnv::default();
        for (version, user_type, table) in [
            // Two parts: "d" and "t".
            (
                0x7400_0004u32,
                &[0u8; 4][..],
                &[2, 1, 0, b'd', 0, 1, 0, b't', 0][..],
            ),
            // One string: "d.t".
            (
                0x7100_0001,
                &[0; 2][..],
                &[3, 0, b'd', 0, b'.', 0, b't', 0][..],
            ),
        ] {
            let ctx = RenderCtx {
                vars: &vars,
                env: &env,
                tds_version: version,
                login_ack: None,
                feature_acks: &[],
                fed_auth_info: None,
                transaction: None,
            };
            let bytes = render(&specs, &ctx).expect("renders");
            let mut expected = vec![0x81, 1, 0];
            expected.extend_from_slice(user_type);
            expected.extend_from_slice(&[9, 0, 0x22, 16, 0, 0, 0]);
            expected.extend_from_slice(table);
            expected.extend_from_slice(&[1, b'n', 0]);
            assert_eq!(bytes, expected, "{version:#x}");
            assert_eq!(decode_stream(&bytes, version, 8).error, None);
        }
    }

    #[test]
    fn check_catches_mistakes() {
        let bad: Vec<TokenSpec> = crate::yaml::from_str("- row: [1]").expect("parses");
        assert!(check(&bad).is_err());
        let bad: Vec<TokenSpec> =
            crate::yaml::from_str("- raw: { hex: \"00\", substitutions: [ { offset: 0, encoding: u32_le, value: \"1\" } ] }")
                .expect("parses");
        assert!(check(&bad).is_err());
        let bad: Vec<TokenSpec> = crate::yaml::from_str(
            "- col_metadata: { columns: [ { name: a, flags: 1, sql_type: int4, table_name: [t] } ] }",
        )
        .expect("parses");
        assert!(check(&bad).is_err());
        assert!(crate::yaml::from_str::<Vec<TokenSpec>>("- bogus: 1").is_err());
    }
}
