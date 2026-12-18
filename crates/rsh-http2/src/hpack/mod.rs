//! HPACK (RFC 7541): static and dynamic tables, Huffman coding, a bounded decoder that
//! records each field's wire representation, and a persona-driven encoder.

pub mod decoder;
pub mod encoder;
pub mod huffman;
#[rustfmt::skip]
mod huffman_table;
pub mod table;

pub use decoder::{DecodeError, DecodedBlock, DecodedField, Decoder, FieldRepresentation};
pub use encoder::{
    EncField, Encoder, FieldRule, HpackEncoderPolicy, HuffmanPolicy, LiteralKind, SizeUpdatePolicy,
    TablePreference,
};
