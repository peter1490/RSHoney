//! Helpers of the `svc-tds` end-to-end tests: a farm serving one TDS surface, a small TDS
//! client built from the engine's public codec, and the system `sqlcmd` when one is installed.

#![allow(dead_code)]

use std::path::PathBuf;
use std::time::Duration;

use rsh_base::Transport;
use rsh_core::fleet::Surface;
use rsh_farm::NodeConfig;
use rsh_farm::frontend::Endpoint;
use rsh_proto_tds::codec::login7::Login7Builder;
use rsh_proto_tds::codec::packet::{HEADER_LEN, PacketHeader, frame, ptype};
use rsh_proto_tds::codec::prelogin;
use rsh_proto_tds::codec::request::encode_sql_batch;
use rsh_proto_tds::codec::request::{AllHeaders, ProcRef, RpcParam, encode_rpc_call};
use rsh_proto_tds::codec::token::{Token, decode_stream};
use rsh_proto_tds::codec::types::{RawValue, TypeInfo, code, render_value};
use rsh_proto_tds::codec::ucs2;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::common::*;

/// Surface port of the TDS decoy.
pub const TDS_PORT: u16 = 1433;
/// The honey login of `illustrative-persona-sql-01.yaml`.
pub const SA: (&str, &str) = ("sa", "Tds-Honey-2026!");
/// A second TDS account (also used for integrated logins).
pub const REPORTING: (&str, &str) = ("reporting", "Rpt-Honey-2026");
/// The account only Redis accepts.
pub const REDIS_ONLY: (&str, &str) = ("default", "Kv-Honey-2026");
/// Service descriptor over the fact-bearing alpha copy.
pub const ALPHA_SERVICE: &str = "illustrative-tds-service.yaml";
/// Service descriptor over the engine's beta persona.
pub const BETA_SERVICE: &str = "illustrative-tds-beta-service.yaml";
/// TDS 7.4.
pub const V74: u32 = 0x7400_0004;
/// The collation of the illustrative personas.
pub const COLL: [u8; 5] = [0x09, 0x04, 0xD0, 0x00, 0x34];

/// The svc-tds fixture directory.
pub fn fixtures() -> PathBuf {
    crate_dir().join("tests/fixtures/svc-tds")
}

/// The TDS surface.
pub fn tds_surface() -> Surface {
    Surface {
        port: TDS_PORT,
        transport: Transport::Tcp,
        protocol: "mssql".into(),
        tls: None,
    }
}

/// The in-memory endpoint of the TDS surface.
pub fn tds_ep() -> Endpoint {
    Endpoint::tcp(decoy_addr(DECOY_IP, TDS_PORT))
}

/// Registers the sql persona, the engine documents (in place in rsh-proto-tds and
/// rsh-proto-ntlm) and, when `service` is given, the service descriptor of the gateway profile.
pub fn configure_tds(c: &mut NodeConfig, service: Option<&str>) {
    let fx = fixtures();
    let cat = &mut c.catalog;
    for p in cat.personas.values_mut() {
        *p = fx.join("illustrative-persona-sql-01.yaml");
    }
    let mut put = |kind: &str, name: &str, path: PathBuf| {
        cat.descriptors
            .entry(kind.into())
            .or_default()
            .insert(name.into(), path);
    };
    if let Some(s) = service {
        let path = if s.starts_with('/') {
            PathBuf::from(s)
        } else {
            fx.join(s)
        };
        put("tds", "illustrative-gateway", path);
    }
    let engine = crate_dir().join("../rsh-proto-tds/tests/fixtures");
    put(
        "tds-persona",
        "illustrative-tds-persona",
        fx.join("illustrative-tds-persona.yaml"),
    );
    put(
        "tds-persona",
        "illustrative-beta",
        engine.join("illustrative-beta.yaml"),
    );
    put(
        "tds-exchanges",
        "illustrative-exchanges",
        engine.join("illustrative-exchanges.yaml"),
    );
    cat.ntlm_personas.insert(
        "illustrative-standalone-server".into(),
        crate_dir().join("../rsh-proto-ntlm/tests/fixtures/illustrative-standalone-server.yaml"),
    );
}

/// A farm serving one decoy with the TDS surface, with `service` as its descriptor.
pub async fn tds_farm(service: &'static str) -> Farm {
    Farm::start(FarmOpts {
        configure: Some(Box::new(move |c: &mut NodeConfig, _| {
            configure_tds(c, Some(service))
        })),
        decoys_from: Some(Box::new(|f: &Fleet| {
            vec![f.decoy_with(&f.decoy, DECOY_IP, vec![tds_surface()])]
        })),
        ..FarmOpts::default()
    })
    .await
}

const IO_TIMEOUT: Duration = Duration::from_secs(15);

/// One message read from the server.
#[derive(Debug, Clone)]
pub struct Reply {
    /// Packets as received.
    pub raw: Vec<u8>,
    /// Reassembled payload.
    pub payload: Vec<u8>,
}

impl Reply {
    /// The token stream.
    pub fn tokens(&self, tds_version: u32) -> Vec<Token> {
        let d = decode_stream(&self.payload, tds_version, 1000);
        assert_eq!(d.error, None, "token stream decodes: {:?}", d.tokens);
        d.tokens
    }
}

/// A minimal TDS client over any stream.
pub struct Client<S> {
    pub io: S,
    pub packet_size: usize,
    /// TDS version the replies are decoded with.
    pub version: u32,
    next_id: u8,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    pub fn new(io: S) -> Self {
        Self {
            io,
            packet_size: 4096,
            version: V74,
            next_id: 1,
        }
    }

    pub async fn send(&mut self, ty: u8, payload: &[u8]) {
        let (bytes, next) = frame(ty, 0, payload, self.packet_size, 0, self.next_id);
        self.next_id = next;
        self.send_raw(&bytes).await;
    }

    pub async fn send_raw(&mut self, bytes: &[u8]) {
        tokio::time::timeout(IO_TIMEOUT, async {
            self.io.write_all(bytes).await?;
            self.io.flush().await
        })
        .await
        .unwrap_or_else(|_| panic!("write timed out"))
        .unwrap_or_else(|e| panic!("write: {e}"));
    }

    /// Reads one message; `None` at end of stream.
    pub async fn read(&mut self) -> Option<Reply> {
        tokio::time::timeout(IO_TIMEOUT, async {
            let mut raw = Vec::new();
            let mut payload = Vec::new();
            loop {
                let mut h = [0u8; HEADER_LEN];
                if self.io.read_exact(&mut h).await.is_err() {
                    return None;
                }
                let header = PacketHeader::parse(&h).unwrap_or_else(|| panic!("bad header {h:?}"));
                let mut body = vec![0u8; usize::from(header.length).saturating_sub(HEADER_LEN)];
                if self.io.read_exact(&mut body).await.is_err() {
                    return None;
                }
                raw.extend_from_slice(&h);
                raw.extend_from_slice(&body);
                payload.extend_from_slice(&body);
                if header.is_eom() {
                    return Some(Reply { raw, payload });
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("read timed out"))
    }

    pub async fn expect(&mut self) -> Reply {
        self.read()
            .await
            .unwrap_or_else(|| panic!("the server closed"))
    }

    pub async fn prelogin(&mut self, encryption: u8) -> Reply {
        self.send(ptype::PRELOGIN, &prelogin_payload(encryption))
            .await;
        self.expect().await
    }

    pub async fn login(&mut self, b: &Login7Builder) -> Reply {
        self.send(ptype::LOGIN7, &b.encode()).await;
        self.expect().await
    }

    pub async fn batch(&mut self, sql: &str) -> Vec<Token> {
        self.send(ptype::SQL_BATCH, &encode_sql_batch(Some(&[]), sql))
            .await;
        let v = self.version;
        self.expect().await.tokens(v)
    }

    pub async fn rpc(&mut self, proc: &str, params: &[RpcParam]) -> Vec<Token> {
        let mut p = AllHeaders::encode(&[]);
        p.extend(
            encode_rpc_call(&ProcRef::Name { name: proc.into() }, 0, params)
                .unwrap_or_else(|e| panic!("{e:?}")),
        );
        self.send(ptype::RPC, &p).await;
        let v = self.version;
        self.expect().await.tokens(v)
    }

    /// True when the server closes within `wait`.
    pub async fn closed_within(&mut self, wait: Duration) -> bool {
        tokio::time::timeout(wait, async {
            let mut b = [0u8; 4096];
            loop {
                match self.io.read(&mut b).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
            }
        })
        .await
        .is_ok()
    }

    /// A SQL login (after a pre-login already sent).
    pub async fn logged_in_after_prelogin(&mut self, user: &str, password: &str) -> Vec<Token> {
        let v = self.version;
        self.login(&login_as(user, password)).await.tokens(v)
    }

    /// Pre-login without TLS, then a SQL login.
    pub async fn logged_in(&mut self, user: &str, password: &str) -> Vec<Token> {
        let _ = self.prelogin(prelogin::encrypt::NOT_SUP).await;
        let v = self.version;
        self.login(&login_as(user, password)).await.tokens(v)
    }
}

/// A client pre-login message: version, encryption, instance, thread id, MARS.
pub fn prelogin_payload(encryption: u8) -> Vec<u8> {
    prelogin::encode(&[
        (prelogin::option::VERSION, vec![1, 2, 0, 3, 0, 0]),
        (prelogin::option::ENCRYPTION, vec![encryption]),
        (prelogin::option::INSTOPT, b"\0".to_vec()),
        (prelogin::option::THREADID, 4242u32.to_be_bytes().to_vec()),
        (prelogin::option::MARS, vec![0]),
    ])
    .unwrap_or_else(|e| panic!("{e:?}"))
}

/// A SQL login with recognisable client names.
pub fn login_as(user: &str, password: &str) -> Login7Builder {
    Login7Builder {
        username: user.into(),
        password: password.into(),
        hostname: "WS-ILLUSTRATIVE".into(),
        app_name: "illustrative-scanner".into(),
        client_interface: "illustrative-lib".into(),
        ..Login7Builder::default()
    }
}

/// An NVARCHAR parameter.
pub fn nvarchar(name: &str, text: &str) -> RpcParam {
    RpcParam {
        name: name.into(),
        status: 0,
        type_info: TypeInfo::ShortLen {
            ty: code::NVARCHAR,
            len: 8000,
            collation: Some(COLL),
        },
        value: RawValue::new(ucs2::encode(text)),
    }
}

/// An INT parameter.
pub fn int4(name: &str, v: i32) -> RpcParam {
    RpcParam {
        name: name.into(),
        status: 0,
        type_info: TypeInfo::ByteLen {
            ty: code::INTN,
            len: 4,
        },
        value: RawValue::new(v.to_le_bytes().to_vec()),
    }
}

/// Rows as text.
pub fn rows(t: &[Token]) -> Vec<Vec<String>> {
    let mut cols = Vec::new();
    let mut out = Vec::new();
    for tok in t {
        match tok {
            Token::ColMetadata { columns: Some(c) } => cols = c.clone(),
            Token::Row { values, .. } => out.push(
                values
                    .iter()
                    .zip(&cols)
                    .map(|(v, c)| render_value(&c.type_info, v).unwrap_or_else(|| "NULL".into()))
                    .collect(),
            ),
            _ => {}
        }
    }
    out
}

/// Errors: (number, message, server).
pub fn errors(t: &[Token]) -> Vec<(i32, String, String)> {
    t.iter()
        .filter_map(|t| match t {
            Token::Error(m) => Some((m.number, m.message.clone(), m.server.clone())),
            _ => None,
        })
        .collect()
}

/// Informational messages: (number, message).
pub fn infos(t: &[Token]) -> Vec<(i32, String)> {
    t.iter()
        .filter_map(|t| match t {
            Token::Info(m) => Some((m.number, m.message.clone())),
            _ => None,
        })
        .collect()
}

/// Whether the stream acknowledges a login.
pub fn logged(t: &[Token]) -> bool {
    t.iter().any(|t| matches!(t, Token::LoginAck { .. }))
}

/// Events of `rshoney.db` whose command is `command`.
pub fn db_commands<'a>(v: &'a [serde_json::Value], command: &str) -> Vec<&'a serde_json::Value> {
    of_dataset(v, "rshoney.db")
        .into_iter()
        .filter(|e| e.pointer("/rshoney/db/command").and_then(|c| c.as_str()) == Some(command))
        .collect()
}

/// Anomaly events with `code`.
pub fn anomalies<'a>(v: &'a [serde_json::Value], code: &str) -> Vec<&'a serde_json::Value> {
    of_dataset(v, "rshoney.anomaly")
        .into_iter()
        .filter(|e| e.pointer("/rshoney/anomaly/code").and_then(|c| c.as_str()) == Some(code))
        .collect()
}

pub fn str_at<'a>(e: &'a serde_json::Value, ptr: &str) -> Option<&'a str> {
    e.pointer(ptr).and_then(|v| v.as_str())
}

/// Every message the node published, as text.
pub fn raw_payloads(farm: &Farm) -> Vec<String> {
    farm.publisher
        .messages()
        .iter()
        .map(|m| String::from_utf8_lossy(&m.payload).into_owned())
        .collect()
}

/// `sqlcmd` (or FreeTDS `tsql`) on the PATH. No container fallback: no SQL Server client image
/// is expected on a test machine, and tests never pull one.
pub fn find_sql_client() -> Option<(String, PathBuf)> {
    ["sqlcmd", "tsql"]
        .iter()
        .find_map(|n| find_tool(n).map(|p| ((*n).to_owned(), p)))
}
