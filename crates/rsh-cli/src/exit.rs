//! Exit codes (stable, documented in the README) and the error every command returns.

use crate::problem::Problem;

/// The process exit status of `rsh`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    /// 0: done.
    Success,
    /// 1: a local failure (file exists, I/O error, unexpected state).
    Failure,
    /// 2: usage: bad arguments, a parameter outside the contract, a missing or unsafe
    /// credential, a refused URL, a missing confirmation.
    Usage,
    /// 3: the API refused the request; its problem code is printed.
    Refused,
    /// 4: the change needs a second approver; it was not made (the approval id is printed when
    /// one exists).
    ApprovalPending,
    /// 5: `If-Match` did not match (412) or was missing (428): someone changed the object.
    PreconditionFailed,
    /// 6: no usable answer from the API: connection, TLS, timeout, redirect, oversized or
    /// malformed response, or a server error without a problem document.
    Network,
    /// 8: `fleet plan --detailed-exitcode` found changes to make.
    PlanHasChanges,
}

impl Exit {
    /// The numeric status.
    pub fn code(self) -> i32 {
        match self {
            Exit::Success => 0,
            Exit::Failure => 1,
            Exit::Usage => 2,
            Exit::Refused => 3,
            Exit::ApprovalPending => 4,
            Exit::PreconditionFailed => 5,
            Exit::Network => 6,
            Exit::PlanHasChanges => 8,
        }
    }
}

/// Why a command failed.
#[derive(Debug, thiserror::Error)]
pub enum CliError {
    /// Bad invocation or configuration (exit 2).
    #[error("{0}")]
    Usage(String),
    /// The operator declined a confirmation (exit 2).
    #[error("aborted: not confirmed")]
    Aborted,
    /// A local failure (exit 1).
    #[error("{0}")]
    Local(String),
    /// The API answered with a problem document (exit 3, 4 or 5 by code).
    #[error("refused by the API: {}", .0.code)]
    Api(Box<Problem>),
    /// No usable answer (exit 6).
    #[error("{0}")]
    Network(String),
    /// A change that waits on a second person (exit 4).
    #[error("{message}")]
    Approval {
        /// What waits.
        message: String,
        /// The approval request, when one exists.
        approval_id: Option<String>,
    },
}

impl CliError {
    /// The exit status for this error.
    pub fn exit(&self) -> Exit {
        match self {
            CliError::Usage(_) | CliError::Aborted => Exit::Usage,
            CliError::Local(_) => Exit::Failure,
            CliError::Network(_) => Exit::Network,
            CliError::Approval { .. } => Exit::ApprovalPending,
            CliError::Api(p) if p.is_approval_required() => Exit::ApprovalPending,
            CliError::Api(p) if p.is_precondition() => Exit::PreconditionFailed,
            CliError::Api(_) => Exit::Refused,
        }
    }

    /// A usage error.
    pub fn usage(msg: impl Into<String>) -> Self {
        CliError::Usage(msg.into())
    }

    /// A local failure.
    pub fn local(msg: impl Into<String>) -> Self {
        CliError::Local(msg.into())
    }
}

impl From<crate::client::ClientError> for CliError {
    fn from(e: crate::client::ClientError) -> Self {
        use crate::client::ClientError as C;
        match e {
            C::Usage(m) => CliError::Usage(m),
            C::Api(p) => CliError::Api(p),
            other => CliError::Network(other.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_codes() {
        let p = |c: &str| {
            CliError::Api(Box::new(Problem {
                code: c.into(),
                ..Problem::default()
            }))
        };
        assert_eq!(p("approval_required").exit().code(), 4);
        assert_eq!(p("precondition_failed").exit().code(), 5);
        assert_eq!(p("precondition_required").exit().code(), 5);
        assert_eq!(p("forbidden").exit().code(), 3);
        assert_eq!(CliError::usage("x").exit().code(), 2);
        assert_eq!(CliError::Network("x".into()).exit().code(), 6);
    }
}
