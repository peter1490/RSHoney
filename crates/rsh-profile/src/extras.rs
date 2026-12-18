//! What an engine hands the runtime with a request besides its bytes: authentication
//! verdicts it reached itself (FORMAT.md §7.5, "External verdicts").

use rsh_base::{AuthDecision, CapturedCredential};

use crate::spec::AuthFailureSpec;

/// Most verdicts one request carries; later ones are ignored.
pub const MAX_EXTERNAL_VERDICTS: usize = 16;

/// Where an authentication exchange the engine ran itself stands for this request.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthVerdict {
    /// The exchange completed: what was captured and the policy's decision.
    Decided {
        credential: CapturedCredential,
        decision: AuthDecision,
    },
    /// The exchange continues; `challenge` is the next leg's token as raw bytes, rendered
    /// by `${auth.challenge}` (encode it with `| base64` in the template).
    Challenged { challenge: Vec<u8> },
    /// The exchange failed.
    Failed { failure: AuthFailureSpec },
}

/// A verdict for one mechanism.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalVerdict {
    /// Mechanism name, compared without case with the extractors' (`mechanism`, or
    /// `scheme: { external: { mechanism } }`).
    pub mechanism: String,
    pub verdict: AuthVerdict,
}

/// Inputs of one request beyond the request itself, for the `*_with_extras` methods of
/// [`crate::Runtime`]. The default carries nothing: the plain methods use it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RequestExtras {
    verdicts: Vec<ExternalVerdict>,
}

impl RequestExtras {
    /// Nothing extra.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a verdict for `mechanism` (the first verdict of a mechanism wins; at most
    /// [`MAX_EXTERNAL_VERDICTS`] are kept).
    pub fn with_verdict(mut self, mechanism: impl Into<String>, verdict: AuthVerdict) -> Self {
        self.push_verdict(mechanism, verdict);
        self
    }

    /// Adds a verdict in place (see [`RequestExtras::with_verdict`]).
    pub fn push_verdict(&mut self, mechanism: impl Into<String>, verdict: AuthVerdict) {
        if self.verdicts.len() < MAX_EXTERNAL_VERDICTS {
            self.verdicts.push(ExternalVerdict {
                mechanism: mechanism.into(),
                verdict,
            });
        }
    }

    /// The verdicts, in the order they were added.
    pub fn verdicts(&self) -> &[ExternalVerdict] {
        &self.verdicts
    }

    /// The verdict for `mechanism`, if any.
    pub(crate) fn verdict_for(&self, mechanism: &str) -> Option<&AuthVerdict> {
        self.verdicts
            .iter()
            .find(|v| v.mechanism.eq_ignore_ascii_case(mechanism))
            .map(|v| &v.verdict)
    }
}
