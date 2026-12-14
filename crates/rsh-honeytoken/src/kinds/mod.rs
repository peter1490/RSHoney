//! Kinds that need more than a render template: JSON web tokens, private-key blobs and
//! password hashes. Everything text-shaped is a [`crate::kind::TemplateKind`].

pub mod crypt;
pub mod hash;
pub mod jwt;
pub mod pem;
