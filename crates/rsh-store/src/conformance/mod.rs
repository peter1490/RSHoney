//! Conformance suites: the same checks run against each in-memory double and each real
//! backend, so the doubles can be trusted in other crates' tests.
//!
//! Every suite is an async function returning `Ok(())` or a [`Failure`] describing the first
//! violated expectation; none panics. Suites that need time to pass take a `clock` callback
//! that advances the store's `Env` (for example `rsh_base::TestEnv::advance`).

pub mod actor_state;
pub mod events;
pub mod objects;
pub mod query;
pub mod state;

/// A violated expectation.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Failure(pub String);

/// Result of a suite.
pub type Outcome = Result<(), Failure>;

/// Advances the store's clock.
pub type Clock<'a> = &'a (dyn Fn(std::time::Duration) + Send + Sync);

macro_rules! ensure {
    ($cond:expr, $($arg:tt)+) => {
        if !$cond {
            return Err($crate::conformance::Failure(format!(
                "{} (line {}): {}", module_path!(), line!(), format!($($arg)+)
            )));
        }
    };
}
pub(crate) use ensure;

/// Converts any error into a failure with context.
pub(crate) fn ctx<E: std::fmt::Display>(what: &'static str) -> impl FnOnce(E) -> Failure {
    move |e| Failure(format!("{what}: {e}"))
}
