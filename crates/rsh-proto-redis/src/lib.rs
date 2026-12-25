//! `rsh-proto-redis` — a persona-driven Redis server engine for RSHoney decoys.
//!
//! The engine speaks RESP2, RESP3 and inline commands without being a Redis server. Every
//! text a client could fingerprint — `HELLO` fields, `INFO` layout, the command table, error
//! texts, `CONFIG` values, limits, timeouts and pacing — comes from a [`RedisPersona`]. Data
//! lives in a [`keyspace::Store`]: an immutable seed with a bounded overlay per principal, so
//! one attacker's writes are visible to that attacker on return and to nobody else.
//!
//! Abuse paths are answered per persona, recorded in full and never carried out: `SAVE` after
//! `CONFIG SET dir/dbfilename` hands the would-be file to a [`PersistenceSink`],
//! `REPLICAOF` raises a [`RedisEventKind::ReplicationRequest`] without connecting,
//! `MODULE LOAD` and scripts are captured and never loaded or interpreted.
//!
//! ```no_run
//! # use std::sync::Arc;
//! # use rsh_proto_redis::*;
//! # async fn demo(io: tokio::net::TcpStream, persona: Arc<RedisPersona>) {
//! let store = Arc::new(keyspace::Store::empty(Default::default(), std::time::SystemTime::now()));
//! let handler = Arc::new(RedisServices::new(store));
//! let env = Arc::new(rsh_base::SystemEnv::new());
//! let summary = serve_connection(io, rsh_base::ConnInfo::for_test(), persona, handler, env).await;
//! # }
//! ```
#![forbid(unsafe_code)]

mod data_types;
mod dtoa;
mod dump;
mod events;
mod geohash;
mod handler;
mod hash_value;
pub mod keyspace;
mod lua;
mod persona;
pub mod rdb;
pub mod resp;
mod session;
pub mod state;
mod stream_data;
mod template;
mod values;
mod waiting;
mod yaml;

use std::sync::Arc;

use rsh_base::{ConnInfo, Env, Io};
use serde::{Deserialize, Serialize};

pub use data_types::{
    BitfieldSpec, BitmapSpec, BlockingSpec, DataTypes, DumpSpec, EncodingNames, GeoSpec, GroupSpec,
    HashCommandSpec, HashExpirySpec, HashtableMemory, HllSpec, InfoField, InfoSpec, KeyCommandSpec,
    ListSpec, LolwutSpec, LolwutVersion, LuaCompileSpec, LuaRegisterSpec, LuaRuntimeSpec,
    LuaServerSpec, LuaShebangSpec, LuaSpec, MemoryModel, ObjectSpec, QuicklistMemory, ReadonlySpec,
    SetSpec, SlowlogSpec, SortedSetSpec, StreamMemory, StreamSpec, WatchSpec,
};
pub use events::{
    AnomalyKind, Arg, AuthForm, ClientInfoSource, EndReason, Outcome, REDACTED, RedisEvent,
    RedisEventKind,
};
pub use handler::{
    DiscardSink, EventLog, MemorySink, NullObserver, PersistMeta, PersistOutcome, PersistWriter,
    PersistedFile, PersistenceSink, RedisHandler, RedisObserver, RedisServices,
};
pub use persona::*;
pub use template::{Template, TemplateError};

/// Service name passed to [`rsh_base::AuthPolicy`].
pub const SERVICE: &str = "redis";

/// What happened on one connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedisSummary {
    /// Why it ended.
    pub end_reason: EndReason,
    /// Protocol version at the end (2 or 3).
    pub protocol: u8,
    /// Authenticated against a persona that requires authentication.
    pub authenticated: bool,
    /// User name of the accepted credential.
    pub user: Option<String>,
    /// Principal the policy accepted.
    pub principal: Option<String>,
    /// Client name (`HELLO SETNAME`, `CLIENT SETNAME`).
    pub client_name: Option<String>,
    /// `CLIENT SETINFO LIB-NAME`.
    pub lib_name: Option<String>,
    /// `CLIENT SETINFO LIB-VER`.
    pub lib_ver: Option<String>,
    /// Credentials presented.
    pub credentials: u64,
    /// Commands received.
    pub commands: u64,
    /// Commands sent inline.
    pub inline_commands: u64,
    /// Commands received in the same read as another.
    pub pipelined_commands: u64,
    /// Commands answered with the miss reply.
    pub misses: u64,
    /// Commands answered with an error.
    pub errors: u64,
    /// Abuse events (persistence, config, replication, modules, scripts, admin, monitor).
    pub abuse_events: u64,
    /// Bytes read.
    pub bytes_in: u64,
    /// Bytes written.
    pub bytes_out: u64,
    /// Largest unparsed input held.
    pub peak_buffered: usize,
    /// Connection duration.
    pub duration_ms: u64,
}

/// Errors that prevent serving a connection at all.
#[derive(Debug, thiserror::Error)]
pub enum RedisError {
    /// The persona is inconsistent.
    #[error(transparent)]
    Persona(#[from] PersonaError),
}

/// Serves one connection until it ends. Never binds, listens, executes, opens files or
/// connects anywhere.
pub async fn serve_connection(
    io: impl Io,
    conn: ConnInfo,
    persona: Arc<RedisPersona>,
    handler: Arc<dyn RedisHandler>,
    env: Arc<dyn Env>,
) -> Result<RedisSummary, RedisError> {
    persona.validate()?;
    Ok(
        session::Session::new(Box::new(io), conn, persona, handler, env)
            .run()
            .await,
    )
}

/// Parses hexadecimal text, ignoring ASCII whitespace.
pub fn parse_hex(text: &str) -> Result<Vec<u8>, String> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !digits.len().is_multiple_of(2) {
        return Err("odd number of hex digits".into());
    }
    digits
        .chunks(2)
        .map(|p| {
            let s = std::str::from_utf8(p).map_err(|_| "non-ASCII hex".to_owned())?;
            u8::from_str_radix(s, 16).map_err(|_| format!("bad hex `{s}`"))
        })
        .collect()
}
