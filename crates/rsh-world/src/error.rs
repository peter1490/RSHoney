//! Errors.

use crate::naming::NamingError;
use crate::text::TemplateError;

/// Why a world could not be generated, loaded or changed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum WorldError {
    /// An input document exceeds its size limit.
    #[error("{what} of {size} bytes exceeds the {limit}-byte limit")]
    TooLarge {
        /// What was being loaded.
        what: &'static str,
        /// Size.
        size: usize,
        /// Limit.
        limit: usize,
    },
    /// An input document could not be parsed.
    #[error("cannot parse {what}: {message}")]
    Parse {
        /// What was being parsed.
        what: &'static str,
        /// Parser message.
        message: String,
    },
    /// The specification is invalid.
    #[error("invalid specification: {0}")]
    InvalidSpec(String),
    /// A data pack is missing or invalid.
    #[error("data pack: {0}")]
    Pack(String),
    /// The software catalogue lacks something the specification needs.
    #[error("catalogue: {0}")]
    Catalog(String),
    /// A naming pattern failed.
    #[error(transparent)]
    Naming(#[from] NamingError),
    /// A template failed.
    #[error("template `{id}`: {source}")]
    Template {
        /// Template identifier.
        id: String,
        /// Cause.
        source: TemplateError,
    },
    /// A generation limit was reached.
    #[error("limit reached: {0}")]
    Limit(String),
    /// The address plan has no room left.
    #[error("address plan exhausted: {0}")]
    AddressSpace(String),
    /// The world cannot be built consistently (for example no name is left).
    #[error("generation failed: {0}")]
    Generation(String),
    /// A frozen world does not match its hash or format.
    #[error("frozen world: {0}")]
    Frozen(String),
    /// An entity referred to does not exist.
    #[error("unknown {kind} `{id}`")]
    UnknownEntity {
        /// Kind.
        kind: &'static str,
        /// Identifier.
        id: String,
    },
    /// Imported content cannot be attached.
    #[error("imported content: {0}")]
    Imported(String),
    /// A token minter failed.
    #[error("token minter: {0}")]
    Mint(String),
    /// A refresh cannot be applied.
    #[error("refresh: {0}")]
    Refresh(String),
}

impl WorldError {
    pub(crate) fn template(id: &str, source: TemplateError) -> Self {
        WorldError::Template {
            id: id.to_owned(),
            source,
        }
    }
}
