//! Wire codecs. Every decoder takes attacker-controlled bytes and returns a [`DecodeError`]
//! instead of panicking; encoders produce exact bytes from explicit parameters.

pub mod activation;
pub mod ber;
pub mod credssp;
pub mod gcc;
pub mod mcs;
pub mod per;
pub mod rdp;
pub mod rdstls;
pub mod reader;
pub mod tpkt;
pub mod x224;

pub use reader::{DecodeError, EncodeError, Reader};
