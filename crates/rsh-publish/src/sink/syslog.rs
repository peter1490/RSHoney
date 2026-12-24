//! Syslog (RFC 5424) over TCP or TLS with octet-counting framing (RFC 6587 §3.4.1, RFC 5425)
//! or over RELP, with an optional CEF body.
//!
//! Message: `<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [SD-ID name="value"...] MSG`.
//! Header fields are restricted to printable US-ASCII and their RFC length limits; PARAM-VALUEs
//! escape `"`, `\` and `]`; MSG never contains raw control characters or line breaks, so neither
//! framing nor a downstream line-based parser can be confused by attacker input. An
//! octet-counted frame is `LEN SP MSG`; a RELP frame carries MSG as the data of a `syslog`
//! command.
//!
//! The connection is kept open between batches and re-established after an error. Messages of a
//! batch already delivered before an error are not re-sent on retry.
//!
//! **What "delivered" means depends on the transport.** Syslog over TCP or TLS has no
//! acknowledgement: a message is counted once the operating system has taken its bytes, and
//! what a connection still holds when it breaks is lost. The sink narrows this by looking at a
//! kept connection before writing to it, so that a collector that closed or restarted between
//! two batches does not take the next one with it; what is in flight when the connection breaks
//! can still be lost. RELP ([`SyslogTransport::Relp`]) has the collector answer every message,
//! and a message is counted only then: nothing is lost, and a message whose answer was lost is
//! sent again (at least once). Use RELP where every alert has to arrive.

use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{BoxFuture, Env};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

use super::http::{Identity, TlsTrust, client_config};
use super::relp;
use super::{
    Batch, DeliveryError, DeliveryItem, Progress, Receipt, ResponseClass, Sink, SinkConfigError,
    template_context,
};
use crate::alert::Severity;
use crate::destination::validate_stream_host;
use crate::escape;
use crate::template::{Escaper, RenderContext, Template};
use crate::timestamp::Timestamp;

/// The certificate a client presents, for a collector that asks for one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientIdentity {
    /// PEM file with the certificate, then any intermediates.
    pub certificate_file: PathBuf,
    /// PEM file with its private key.
    pub key_file: PathBuf,
}

impl ClientIdentity {
    /// Reads both files.
    fn load(&self) -> Result<Identity, SinkConfigError> {
        let read = |path: &Path| {
            let mut pem = Vec::new();
            std::fs::File::open(path)
                .and_then(|f| f.take(MAX_PEM).read_to_end(&mut pem))
                .map_err(|e| SinkConfigError::Tls(format!("{}: {e}", path.display())))?;
            Ok::<_, SinkConfigError>(pem)
        };
        let chain = CertificateDer::pem_slice_iter(&read(&self.certificate_file)?)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| SinkConfigError::Tls(format!("client certificate: {e}")))?;
        if chain.is_empty() {
            return Err(SinkConfigError::Tls("no certificate in PEM".into()));
        }
        // The error names no byte of the key file.
        let key = PrivateKeyDer::from_pem_slice(&read(&self.key_file)?)
            .map_err(|_| SinkConfigError::Tls("no private key in the key file".into()))?;
        Ok((chain, key))
    }
}

/// Largest certificate or key file read.
const MAX_PEM: u64 = 1 << 20;

/// Transport.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum SyslogTransport {
    /// Plain TCP. Alerts travel in clear: use only on a protected segment.
    Tcp,
    /// TLS (RFC 5425).
    Tls {
        /// Name to verify in the certificate (defaults to the host).
        #[serde(default)]
        server_name: Option<String>,
        /// Trust settings.
        #[serde(default)]
        trust: TlsTrust,
    },
    /// RELP over plain TCP: every message is acknowledged by the collector. Alerts travel in
    /// clear: use only on a protected segment.
    Relp,
    /// RELP over TLS.
    RelpTls {
        /// Name to verify in the certificate (defaults to the host).
        #[serde(default)]
        server_name: Option<String>,
        /// Trust settings.
        #[serde(default)]
        trust: TlsTrust,
        /// Certificate to present. rsyslog's `imrelp` asks for one unless it is set up not
        /// to.
        #[serde(default)]
        identity: Option<ClientIdentity>,
    },
}

/// CEF body settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CefConfig {
    /// Device vendor.
    pub vendor: String,
    /// Device product.
    pub product: String,
    /// Device version.
    pub version: String,
    /// Signature id template.
    #[serde(default = "default_sig")]
    pub signature_id: String,
    /// Name template.
    #[serde(default = "default_cef_name")]
    pub name: String,
    /// Extension key → value template.
    #[serde(default)]
    pub extensions: BTreeMap<String, String>,
}

fn default_sig() -> String {
    "{{ item.rule_id | default('rshoney') }}".to_owned()
}
fn default_cef_name() -> String {
    "{{ item.title | default('rshoney event') }}".to_owned()
}

/// MSG body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum SyslogBody {
    /// The item body as compact JSON.
    Json,
    /// A text template.
    Template {
        /// The template.
        template: String,
    },
    /// CEF.
    Cef(CefConfig),
}

fn default_facility() -> u8 {
    16
}
fn default_app() -> String {
    "rshoney".to_owned()
}
fn default_msgid() -> String {
    "alert".to_owned()
}
fn default_sd_id() -> String {
    "rshoney@32473".to_owned()
}
fn default_params() -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    m.insert("id".to_owned(), "{{ item_id }}".to_owned());
    m.insert(
        "severity".to_owned(),
        "{{ severity | default('none') }}".to_owned(),
    );
    m
}
fn default_max_len() -> usize {
    8192
}
fn default_timeout() -> u64 {
    5000
}

/// Syslog configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyslogConfig {
    /// Destination name.
    pub name: String,
    /// Collector host name or address.
    pub host: String,
    /// Collector port.
    pub port: u16,
    /// Optional pinned host list.
    #[serde(default)]
    pub pinned_hosts: Option<Vec<String>>,
    /// Transport.
    pub transport: SyslogTransport,
    /// Facility, 0–23 (default 16, local0).
    #[serde(default = "default_facility")]
    pub facility: u8,
    /// HOSTNAME field.
    #[serde(default)]
    pub hostname: String,
    /// APP-NAME field.
    #[serde(default = "default_app")]
    pub app_name: String,
    /// MSGID field.
    #[serde(default = "default_msgid")]
    pub msgid: String,
    /// SD-ID of the structured-data element (default uses the documentation enterprise number
    /// 32473; set your own).
    #[serde(default = "default_sd_id")]
    pub sd_id: String,
    /// PARAM-NAME → value template.
    #[serde(default = "default_params")]
    pub sd_params: BTreeMap<String, String>,
    /// MSG body.
    pub body: SyslogBody,
    /// Longest message (bytes, frame length prefix excluded); MSG is cut to fit.
    #[serde(default = "default_max_len")]
    pub max_message_bytes: usize,
    /// Connect timeout, milliseconds.
    #[serde(default = "default_timeout")]
    pub connect_timeout_ms: u64,
    /// Write timeout per batch, milliseconds.
    #[serde(default = "default_timeout")]
    pub write_timeout_ms: u64,
}

/// RFC 5424 severity for an alert severity.
pub fn syslog_severity(s: Option<Severity>) -> u8 {
    match s {
        Some(Severity::Critical) => 2,
        Some(Severity::High) => 3,
        Some(Severity::Medium) => 4,
        Some(Severity::Low) => 5,
        Some(Severity::Informational) | None => 6,
    }
}

/// CEF severity (0–10) for an alert severity.
pub fn cef_severity(s: Option<Severity>) -> u8 {
    match s {
        Some(Severity::Critical) => 10,
        Some(Severity::High) => 8,
        Some(Severity::Medium) => 5,
        Some(Severity::Low) => 3,
        Some(Severity::Informational) | None => 1,
    }
}

enum Body {
    Json,
    Template(Template),
    Cef {
        cfg: Box<CefConfig>,
        sig: Template,
        name: Template,
        ext: Vec<(String, Template)>,
    },
}

/// A connection to the collector.
trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

type Conn = Box<dyn Stream>;

/// A kept connection, and how it is spoken to.
enum Link {
    Framed(Conn),
    Relp(relp::Session<Conn>),
}

impl Link {
    /// Whether the collector has closed, or said something it was not asked: nothing is
    /// expected from it between two batches.
    async fn is_dead(&mut self) -> bool {
        // Lets the runtime take in what has arrived since the last batch.
        tokio::task::yield_now().await;
        let stream = match self {
            Link::Framed(stream) => stream,
            Link::Relp(session) => {
                if session.has_unread() {
                    return true;
                }
                session.stream()
            }
        };
        std::future::poll_fn(|cx| {
            let mut byte = [0u8; 1];
            let mut buf = ReadBuf::new(&mut byte);
            // One look: an end of stream, an error or unasked bytes all end this connection.
            std::task::Poll::Ready(Pin::new(&mut *stream).poll_read(cx, &mut buf).is_ready())
        })
        .await
    }
}

/// The syslog sink.
pub struct SyslogSink {
    cfg: SyslogConfig,
    params: Vec<(String, Template)>,
    body: Body,
    tls: Option<(
        tokio_rustls::TlsConnector,
        rustls::pki_types::ServerName<'static>,
    )>,
    conn: tokio::sync::Mutex<Option<Link>>,
    progress: Progress,
    env: Arc<dyn Env>,
}

impl std::fmt::Debug for SyslogSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyslogSink")
            .field("name", &self.cfg.name)
            .field("host", &self.cfg.host)
            .field("port", &self.cfg.port)
            .finish()
    }
}

/// The TLS connector and the name to verify.
fn tls_connector(
    host: &str,
    server_name: Option<&str>,
    trust: &TlsTrust,
    identity: Option<Identity>,
) -> Result<
    (
        tokio_rustls::TlsConnector,
        rustls::pki_types::ServerName<'static>,
    ),
    SinkConfigError,
> {
    let config = client_config(trust, &[], identity)?;
    let name = server_name.unwrap_or(host).to_owned();
    let name = rustls::pki_types::ServerName::try_from(name)
        .map_err(|_| SinkConfigError::Tls("invalid server name".into()))?;
    Ok((tokio_rustls::TlsConnector::from(Arc::new(config)), name))
}

/// Length of the header with NILVALUE structured data: `<PRI>1 TIMESTAMP HOST APP - MSGID -`.
fn fixed_header_len(cfg: &SyslogConfig) -> usize {
    let field = |s: &str, max: usize| s.chars().take(max).count().max(1);
    // "<191>1 " + "YYYY-MM-DDTHH:MM:SS.mmmZ " + host + " " + app + " - " + msgid + " -"
    7usize
        .saturating_add(25)
        .saturating_add(field(&cfg.hostname, 255))
        .saturating_add(1)
        .saturating_add(field(&cfg.app_name, 48))
        .saturating_add(3)
        .saturating_add(field(&cfg.msgid, 32))
        .saturating_add(2)
}

impl SyslogSink {
    /// Validates and builds.
    pub fn new(cfg: SyslogConfig, env: Arc<dyn Env>) -> Result<Self, SinkConfigError> {
        validate_stream_host(&cfg.host, cfg.pinned_hosts.as_ref())?;
        if cfg.facility > 23 {
            return Err(SinkConfigError::Invalid("facility must be 0-23".into()));
        }
        if !escape::syslog_sd_name_valid(&cfg.sd_id) {
            return Err(SinkConfigError::Invalid("invalid sd_id".into()));
        }
        if cfg.max_message_bytes < 256 {
            return Err(SinkConfigError::Invalid(
                "max_message_bytes must be >= 256".into(),
            ));
        }
        // The fixed part of the header (PRI, version, timestamp, configured fields, NILVALUE
        // structured data) must leave room for structured data and a message.
        let fixed = fixed_header_len(&cfg);
        if fixed > cfg.max_message_bytes / 2 {
            return Err(SinkConfigError::Invalid(
                "hostname, app_name and msgid are too long for max_message_bytes".into(),
            ));
        }
        if cfg.sd_params.len() > 32 {
            return Err(SinkConfigError::Invalid("at most 32 sd_params".into()));
        }
        let mut params = Vec::new();
        for (k, t) in &cfg.sd_params {
            if !escape::syslog_sd_name_valid(k) {
                return Err(SinkConfigError::Invalid(format!(
                    "invalid PARAM-NAME {}",
                    escape::visible(k, 40)
                )));
            }
            params.push((k.clone(), Template::parse(t)?));
        }
        let body = match &cfg.body {
            SyslogBody::Json => Body::Json,
            SyslogBody::Template { template } => Body::Template(Template::parse(template)?),
            SyslogBody::Cef(c) => {
                let mut ext = Vec::new();
                for (k, t) in &c.extensions {
                    if !escape::cef_ext_key_valid(k) {
                        return Err(SinkConfigError::Invalid(format!(
                            "invalid CEF key {}",
                            escape::visible(k, 40)
                        )));
                    }
                    ext.push((k.clone(), Template::parse(t)?));
                }
                Body::Cef {
                    cfg: Box::new(c.clone()),
                    sig: Template::parse(&c.signature_id)?,
                    name: Template::parse(&c.name)?,
                    ext,
                }
            }
        };
        let tls = match &cfg.transport {
            SyslogTransport::Tcp | SyslogTransport::Relp => None,
            SyslogTransport::Tls { server_name, trust } => Some(tls_connector(
                &cfg.host,
                server_name.as_deref(),
                trust,
                None,
            )?),
            SyslogTransport::RelpTls {
                server_name,
                trust,
                identity,
            } => {
                let identity = identity.as_ref().map(ClientIdentity::load).transpose()?;
                Some(tls_connector(
                    &cfg.host,
                    server_name.as_deref(),
                    trust,
                    identity,
                )?)
            }
        };
        Ok(Self {
            cfg,
            params,
            body,
            tls,
            conn: tokio::sync::Mutex::new(None),
            progress: Progress::default(),
            env,
        })
    }

    /// One RFC 5424 message (without framing) for item `index` of `batch`.
    pub fn message(&self, batch: &Batch, item: &DeliveryItem, now: Timestamp) -> String {
        let ctx = template_context(batch, item, &BTreeMap::new());
        let rctx = RenderContext::new(&ctx);
        let pri = u16::from(self.cfg.facility)
            .saturating_mul(8)
            .saturating_add(u16::from(syslog_severity(item.severity)));
        let mut header = format!(
            "<{pri}>1 {} {} {} - {} ",
            now.to_rfc3339(),
            escape::syslog_header(&self.cfg.hostname, 255),
            escape::syslog_header(&self.cfg.app_name, 48),
            escape::syslog_header(&self.cfg.msgid, 32),
        );
        // Each PARAM-VALUE gets an equal share of a quarter of the message budget (escaping at
        // most doubles it), so structured data never pushes the message over the limit; if it
        // still does not fit, the structured data is dropped rather than the frame overrun.
        let max = self.cfg.max_message_bytes;
        let cap = (max / 4)
            .checked_div(self.params.len())
            .unwrap_or(0)
            .min(1024);
        let mut sd = String::new();
        if !self.params.is_empty() {
            sd.push('[');
            sd.push_str(&self.cfg.sd_id);
            for (k, t) in &self.params {
                let v = t.render(&rctx, Escaper::None);
                sd.push(' ');
                sd.push_str(k);
                sd.push_str("=\"");
                sd.push_str(&escape::syslog_param_value(&v, cap));
                sd.push('"');
            }
            sd.push(']');
        }
        if sd.is_empty() || header.len().saturating_add(sd.len()).saturating_add(1) > max {
            header.push('-');
        } else {
            header.push_str(&sd);
        }
        let msg = match &self.body {
            Body::Json => {
                escape::json_line_safe(serde_json::to_string(&item.body).unwrap_or_default())
            }
            Body::Template(t) => t.render(&rctx, Escaper::SyslogMsg),
            Body::Cef {
                cfg,
                sig,
                name,
                ext,
            } => {
                let mut s = format!(
                    "CEF:0|{}|{}|{}|{}|{}|{}|",
                    escape::cef_header(&cfg.vendor, 63),
                    escape::cef_header(&cfg.product, 63),
                    escape::cef_header(&cfg.version, 31),
                    escape::cef_header(&sig.render(&rctx, Escaper::None), 1023),
                    escape::cef_header(&name.render(&rctx, Escaper::None), 512),
                    cef_severity(item.severity),
                );
                for (i, (k, t)) in ext.iter().enumerate() {
                    if i > 0 {
                        s.push(' ');
                    }
                    s.push_str(k);
                    s.push('=');
                    s.push_str(&t.render(&rctx, Escaper::CefValue));
                }
                // CEF values may carry `\n` escapes but never raw controls.
                escape::visible(&s, usize::MAX)
            }
        };
        let budget = self
            .cfg
            .max_message_bytes
            .saturating_sub(header.len().saturating_add(1));
        let msg = escape::truncate(&msg, budget);
        format!("{header} {msg}")
    }

    async fn connect(&self) -> Result<Conn, DeliveryError> {
        let t = Duration::from_millis(self.cfg.connect_timeout_ms);
        let tcp = tokio::time::timeout(
            t,
            TcpStream::connect((self.cfg.host.as_str(), self.cfg.port)),
        )
        .await
        .map_err(|_| DeliveryError::transient(ResponseClass::Timeout, "connect timed out"))?
        .map_err(|_| DeliveryError::transient(ResponseClass::Connect, "could not connect"))?;
        let _ = tcp.set_nodelay(true);
        match &self.tls {
            None => Ok(Box::new(tcp)),
            Some((connector, name)) => {
                let tls = tokio::time::timeout(t, connector.connect(name.clone(), tcp))
                    .await
                    .map_err(|_| {
                        DeliveryError::transient(ResponseClass::Timeout, "TLS handshake timed out")
                    })?
                    .map_err(|_| {
                        DeliveryError::transient(ResponseClass::Connect, "TLS handshake failed")
                    })?;
                Ok(Box::new(tls))
            }
        }
    }

    async fn open(&self) -> Result<Link, DeliveryError> {
        let conn = self.connect().await?;
        Ok(match self.cfg.transport {
            SyslogTransport::Tcp | SyslogTransport::Tls { .. } => Link::Framed(conn),
            SyslogTransport::Relp | SyslogTransport::RelpTls { .. } => {
                let deadline = Duration::from_millis(self.cfg.write_timeout_ms);
                Link::Relp(relp::Session::open(conn, deadline).await?)
            }
        })
    }

    async fn send(&self, batch: &Batch) -> Result<Receipt, DeliveryError> {
        let mut guard = self.conn.lock().await;
        if let Some(link) = guard.as_mut()
            && link.is_dead().await
        {
            *guard = None;
        }
        // Taken out while in use: a batch that is abandoned half-way leaves no connection
        // behind in an unknown state.
        let mut link = match guard.take() {
            Some(link) => link,
            None => self.open().await?,
        };
        let start = self.progress.get(&batch.id);
        let now = Timestamp::now(self.env.as_ref());
        let messages = batch
            .items
            .iter()
            .skip(start)
            .map(|item| self.message(batch, item, now));
        let mut bytes = 0usize;
        match &mut link {
            Link::Framed(conn) => {
                let deadline = Duration::from_millis(self.cfg.write_timeout_ms);
                for (i, msg) in messages.enumerate() {
                    let frame = format!("{} {msg}", msg.len());
                    let write = async {
                        conn.write_all(frame.as_bytes()).await?;
                        conn.flush().await
                    };
                    match tokio::time::timeout(deadline, write).await {
                        Ok(Ok(())) => {}
                        Ok(Err(_)) => {
                            return Err(DeliveryError::transient(
                                ResponseClass::Protocol,
                                "write failed",
                            ));
                        }
                        Err(_) => {
                            return Err(DeliveryError::transient(
                                ResponseClass::Timeout,
                                "write timed out",
                            ));
                        }
                    }
                    bytes = bytes.saturating_add(frame.len());
                    self.progress
                        .set(&batch.id, start.saturating_add(i).saturating_add(1));
                }
            }
            Link::Relp(session) => {
                let taken = |n: usize| self.progress.set(&batch.id, start.saturating_add(n));
                bytes = session.deliver(messages, taken).await?;
            }
        }
        *guard = Some(link);
        self.progress.clear(&batch.id);
        let sent = batch.items.len().saturating_sub(start);
        Ok(Receipt::new(None, sent, batch.items.len(), bytes))
    }
}

impl Sink for SyslogSink {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn deliver<'a>(&'a self, batch: &'a Batch) -> BoxFuture<'a, Result<Receipt, DeliveryError>> {
        Box::pin(self.send(batch))
    }
}

/// Splits an octet-counted stream into messages (for tests and receivers). Returns the messages
/// and the unconsumed remainder, or `None` on a malformed frame.
pub fn parse_octet_counted(mut buf: &[u8]) -> Option<(Vec<String>, Vec<u8>)> {
    let mut out = Vec::new();
    loop {
        let Some(sp) = buf.iter().position(|&b| b == b' ') else {
            return Some((out, buf.to_vec()));
        };
        let len_txt = std::str::from_utf8(buf.get(..sp)?).ok()?;
        if len_txt.is_empty() || len_txt.len() > 9 || !len_txt.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let len: usize = len_txt.parse().ok()?;
        let start = sp.checked_add(1)?;
        let end = start.checked_add(len)?;
        let Some(msg) = buf.get(start..end) else {
            return Some((out, buf.to_vec()));
        };
        out.push(String::from_utf8(msg.to_vec()).ok()?);
        buf = buf.get(end..)?;
    }
}

/// Parses the SD-ELEMENT of a message produced by [`SyslogSink::message`] into its parameters,
/// unescaping values. For tests and receivers; `None` if malformed.
pub fn parse_sd_params(msg: &str) -> Option<(String, BTreeMap<String, String>)> {
    // Skip six header fields.
    let mut rest = msg;
    for _ in 0..6 {
        let (_, r) = rest.split_once(' ')?;
        rest = r;
    }
    let mut chars = rest.chars().peekable();
    if chars.next()? != '[' {
        return None;
    }
    let mut id = String::new();
    while let Some(&c) = chars.peek() {
        if c == ' ' || c == ']' {
            break;
        }
        id.push(c);
        chars.next();
    }
    let mut params = BTreeMap::new();
    loop {
        match chars.next()? {
            ']' => return Some((id, params)),
            ' ' => {
                let mut name = String::new();
                loop {
                    match chars.next()? {
                        '=' => break,
                        c => name.push(c),
                    }
                }
                if chars.next()? != '"' {
                    return None;
                }
                let mut value = String::new();
                loop {
                    match chars.next()? {
                        '\\' => value.push(chars.next()?),
                        '"' => break,
                        c => value.push(c),
                    }
                }
                params.insert(name, value);
            }
            _ => return None,
        }
    }
}
