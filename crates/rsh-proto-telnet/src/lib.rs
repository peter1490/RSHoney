//! Persona-driven Telnet server engine for RSHoney.
//!
//! The engine speaks the Telnet protocol byte-exactly as a persona describes it: the opening
//! negotiation (order, grouping, pauses), the answers per option through a full RFC 1143
//! Q-method state machine, bounded subnegotiation capture (terminal type, window size, speed,
//! X display, `NEW-ENVIRON` and the old `ENVIRON`), in-band commands, the banner, a scripted
//! login with per-prompt echo, failure texts, delays and limits, and finally a
//! [`SessionBackend`] that sees clean data while the engine keeps option processing, `IAC`
//! escaping, output conversion and echo.
//!
//! Every credential goes to the caller's [`rsh_base::AuthPolicy`] and is reported as a
//! [`rsh_base::CapturedCredential`]; every negotiation, subnegotiation, command, typed line
//! (with keystroke timing) and anomaly is reported as a typed [`TelnetEvent`].
//!
//! ```no_run
//! # use std::sync::Arc;
//! # use rsh_proto_telnet::*;
//! # async fn demo(io: tokio::net::TcpStream, persona: TelnetPersona) -> Result<(), TelnetError> {
//! let services = TelnetServices::new();
//! let summary = serve_connection(
//!     io,
//!     rsh_base::ConnInfo::for_test(),
//!     Arc::new(persona),
//!     Arc::new(services),
//!     Arc::new(rsh_base::SystemEnv::new()),
//! )
//! .await?;
//! println!("{:?}", summary.end_reason);
//! # Ok(()) }
//! ```

#![forbid(unsafe_code)]

mod backend;
mod codec;
mod editor;
mod events;
mod handler;
mod option;
mod persona;
mod session;
pub mod subneg;
mod template;

use std::sync::Arc;

use rsh_base::{ConnInfo, Env, Io};

pub use backend::{
    BackendContext, BackendExit, BackendInput, BackendIo, RefusingBackend, ScriptedBackend,
    SessionBackend,
};
pub use events::{
    AnomalyKind, BackendExitReason, ClientFingerprint, Direction, EndReason, FP_MAX_ENV,
    FP_MAX_NEGOTIATIONS, FP_MAX_TTYPES, InbandCommand, LineEnd, LineFate, Negotiated, Stage,
    TelnetEvent, TelnetEventKind, TelnetSummary, WindowSize, hex_bytes, hex_bytes_opt,
};
pub use handler::{EventLog, NullObserver, TelnetHandler, TelnetObserver, TelnetServices};
pub use option::{Answer, QState, Side, TelnetOption, Verb};
pub use persona::{
    AuthenticationRules, BareCr, BareLf, CharsetRules, DateFormat, DisabledSubneg, Echo,
    EmptyUsername, Field, HexBytes, Identity, InbandRules, InputMode, InputRules, InterruptAction,
    Limits, LinemodeRules, LoginRules, LoginStep, Negotiation, NonPrintable, OpeningStep,
    OptionPolicy, OutItem, OutputRules, OverBudget, OverLong, PersonaError, SessionRules,
    SlcAnswer, StartTlsRules, SubnegIac, SubnegReply, TelnetPersona, Terminator, Timeouts,
};
pub use subneg::{AuthCommand, AuthPair, EncryptCommand, EnvCommand, EnvKind, EnvVar, SubnegInfo};
pub use template::{Template, TemplateError};

/// Service name passed to [`rsh_base::AuthPolicy::check`].
pub const SERVICE: &str = "telnet";

/// Telnet byte values (`IAC`, `WILL`, `SB`…), for tests and integrators.
pub mod wire {
    pub use crate::option::{
        ABORT, AO, AYT, BRK, DM, DO, DONT, EC, EL, EOR, GA, IAC, IP, NOP, SB, SE, SUSP, WILL, WONT,
        XEOF,
    };
}

/// Errors that prevent the engine from serving a connection at all.
#[derive(Debug, thiserror::Error)]
pub enum TelnetError {
    /// The persona is inconsistent.
    #[error(transparent)]
    Persona(#[from] PersonaError),
}

/// Serves one Telnet connection until it ends. Never binds or listens; `io` is the accepted
/// stream (the caller records the raw bytes by wrapping it).
pub async fn serve_connection(
    io: impl Io,
    conn: ConnInfo,
    persona: Arc<TelnetPersona>,
    handler: Arc<dyn TelnetHandler>,
    env: Arc<dyn Env>,
) -> Result<TelnetSummary, TelnetError> {
    persona.validate()?;
    let engine = session::Engine::new(
        Box::new(io),
        &conn,
        &persona,
        handler.as_ref(),
        env.as_ref(),
    );
    Ok(engine.run().await)
}
