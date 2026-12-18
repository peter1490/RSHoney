//! HTTP/1.x: head parser, client and server header-order fingerprints, favicon hash, and
//! (feature `ja4plus`) JA4H.

mod favicon;
mod head;
#[cfg(feature = "ja4plus")]
mod ja4h;

pub use favicon::{base64_encodebytes, favicon_fingerprint, favicon_mmh3, murmur3_32};
pub use head::{
    HeaderField, HeaderOrder, HttpHead, HttpLimits, StartLine, header_order,
    http_client_fingerprint, http_server_fingerprint, parse_head,
};
#[cfg(feature = "ja4plus")]
pub use ja4h::{
    Ja4h, ja4h, ja4h_fingerprint, ja4h_from_head, language_code, method_code, version_code,
};
