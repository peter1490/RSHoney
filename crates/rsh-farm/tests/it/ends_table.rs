//! A client that sends everything and leaves, over real sockets: what each service records
//! of 20 sessions that end with a close, a half close or a reset.
//!
//! Every client reads what the server says first, when the server speaks first, then writes
//! all it has in one go: a login and three commands (RDP: the login). Each session must have
//! one credential event, and each command must be in one event.
//!
//! `cargo test --features all-services --test it ends_table:: -- --nocapture` prints the
//! table.

// `ring::default_provider` is deprecated only because it lacks post-quantum groups.
#![allow(deprecated)]

use std::collections::BTreeMap;
use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;

use crate::common::*;

/// Sessions of each service and ending.
const SESSIONS: usize = 20;
/// Commands a session sends, for the services that take commands.
const COMMANDS: usize = 3;
/// The longest a client waits for the server.
const PATIENCE: Duration = Duration::from_secs(10);

/// How a client leaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ending {
    /// Writes and closes.
    Close,
    /// Writes, closes its half, then reads what still comes.
    HalfClose,
    /// Writes and resets.
    Reset,
}

const ENDINGS: [Ending; 3] = [Ending::Close, Ending::HalfClose, Ending::Reset];

/// The TCP connection under a client's stream: a reset is asked of it.
trait Under {
    fn tcp(&self) -> &TcpStream;
}

impl Under for TcpStream {
    fn tcp(&self) -> &TcpStream {
        self
    }
}

#[cfg(any(feature = "svc-mail", feature = "svc-windows"))]
impl Under for tokio_rustls::client::TlsStream<TcpStream> {
    fn tcp(&self) -> &TcpStream {
        self.get_ref().0
    }
}

async fn connect(addr: SocketAddr) -> TcpStream {
    let s = TcpStream::connect(addr)
        .await
        .unwrap_or_else(|e| panic!("connect {addr}: {e}"));
    // What is written must leave at once: a reset drops what the client still holds.
    s.set_nodelay(true).unwrap_or_else(|e| panic!("{e}"));
    s
}

#[cfg(any(feature = "svc-shell", feature = "svc-ftp", feature = "svc-mail"))]
/// Reads until `needle` has been seen.
async fn read_until<S: AsyncRead + Unpin>(s: &mut S, needle: &str) {
    let mut seen = Vec::new();
    let mut chunk = [0u8; 4096];
    let found = tokio::time::timeout(PATIENCE, async {
        while !String::from_utf8_lossy(&seen).contains(needle) {
            match s.read(&mut chunk).await {
                Ok(n) if n > 0 => seen.extend_from_slice(&chunk[..n]),
                _ => return false,
            }
        }
        true
    })
    .await;
    assert_eq!(
        found,
        Ok(true),
        "no {needle:?} in {:?}",
        String::from_utf8_lossy(&seen)
    );
}

/// Writes `bytes` and ends the connection as `how` says.
async fn leave<S: AsyncRead + AsyncWrite + Under + Unpin>(mut s: S, bytes: &[u8], how: Ending) {
    let _ = s.write_all(bytes).await;
    let _ = s.flush().await;
    match how {
        Ending::Close => {}
        Ending::Reset => {
            let _ = s.tcp().set_zero_linger();
        }
        Ending::HalfClose => {
            let _ = s.shutdown().await;
            let mut rest = [0u8; 4096];
            let _ = tokio::time::timeout(PATIENCE, async {
                while matches!(s.read(&mut rest).await, Ok(n) if n > 0) {}
            })
            .await;
        }
    }
}

/// The marks the commands of one session carry.
fn marks(ending: Ending, session: usize) -> Vec<String> {
    let e = match ending {
        Ending::Close => 'c',
        Ending::HalfClose => 'h',
        Ending::Reset => 'r',
    };
    (0..COMMANDS)
        .map(|k| format!("mk{e}{session:02}n{k}"))
        .collect()
}

/// Runs the three endings of one service, each on a farm of its own, and checks the table.
/// Returns the events of the three endings.
async fn run<F, Fut, S, SFut>(
    service: &str,
    port: u16,
    commands: usize,
    start: F,
    session: S,
) -> Vec<serde_json::Value>
where
    F: Fn() -> Fut,
    Fut: Future<Output = Farm>,
    S: Fn(SocketAddr, Ending, Vec<String>) -> SFut,
    SFut: Future<Output = ()> + Send + 'static,
{
    let mut table = Vec::new();
    let mut all = Vec::new();
    let mut complete = true;
    for ending in ENDINGS {
        let mut farm = start().await;
        let addr = farm.addr(DECOY_IP, port);
        let mut clients = JoinSet::new();
        for i in 0..SESSIONS {
            clients.spawn(session(addr, ending, marks(ending, i)));
        }
        while let Some(done) = clients.join_next().await {
            done.unwrap_or_else(|e| panic!("{service} {ending:?}: {e}"));
        }
        // Sessions that do not end are cut by the node stopping.
        for _ in 0..400 {
            if summaries(&farm.event_values()).len() >= SESSIONS {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        farm.stop().await;
        let events = farm.event_values();

        let mut logins: BTreeMap<&str, usize> = BTreeMap::new();
        // A user name alone (the cookie of an RDP client) is not a login.
        for e in events.iter().filter(|e| {
            dataset(e) == "rshoney.credential"
                && e.pointer("/rshoney/credential/secret_kind")
                    .and_then(|k| k.as_str())
                    != Some("none")
        }) {
            *logins.entry(session_of(e)).or_default() += 1;
        }
        let credentials = logins.len();
        let doubled = logins.values().filter(|n| **n > 1).count();
        let others: Vec<String> = events
            .iter()
            // A database service records a miss beside the request it could not answer.
            .filter(|e| dataset(e) != "rshoney.credential")
            .filter(|e| e.pointer("/rshoney/db/command").and_then(|c| c.as_str()) != Some("Miss"))
            .map(|e| e.to_string())
            .collect();
        let (mut recorded, mut twice) = (0, 0);
        for i in 0..SESSIONS {
            for mark in marks(ending, i).into_iter().take(commands) {
                let in_events = others.iter().filter(|e| e.contains(&mark)).count();
                recorded += usize::from(in_events >= 1);
                twice += usize::from(in_events >= 2);
            }
        }
        complete &= credentials == SESSIONS
            && doubled == 0
            && recorded == SESSIONS * commands
            && twice == 0;
        table.push(format!(
            "{service:9} {:9} credentials {credentials:2}/{SESSIONS} (twice {doubled}), \
             commands {recorded:2}/{} (twice {twice})",
            format!("{ending:?}"),
            SESSIONS * commands,
        ));
        all.extend(events);
    }
    let table = table.join("\n");
    println!("{table}");
    assert!(complete, "evidence lost or doubled:\n{table}");
    all
}

#[cfg(feature = "svc-shell")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn telnet_keeps_what_a_client_sent_before_it_left() {
    use crate::svc_shell_support::{PASSWORD, TELNET_PORT, USER, shell_catalog, shell_decoy};

    let start = || {
        Farm::start(FarmOpts {
            configure: Some(Box::new(|c, _| shell_catalog(c))),
            decoys_from: Some(Box::new(|f| vec![shell_decoy(f)])),
            ..FarmOpts::default()
        })
    };
    run(
        "telnet",
        TELNET_PORT,
        COMMANDS,
        start,
        |addr, how, marks| async move {
            let mut s = connect(addr).await;
            read_until(&mut s, "ogin").await;
            let mut all = format!("{USER}\r\n{PASSWORD}\r\n");
            for mark in &marks {
                all.push_str(&format!("echo {mark}\r\n"));
            }
            leave(s, all.as_bytes(), how).await;
        },
    )
    .await;
}

/// The same behind a command that is still running when the client hangs up: the lines the
/// command line never ran are in `command` events all the same, as not executed.
#[cfg(feature = "svc-shell")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn telnet_keeps_what_stood_behind_a_slow_command() {
    use crate::svc_shell_support::{PASSWORD, TELNET_PORT, USER, shell_catalog, shell_decoy};

    let start = || {
        Farm::start(FarmOpts {
            configure: Some(Box::new(|c, _| shell_catalog(c))),
            decoys_from: Some(Box::new(|f| vec![shell_decoy(f)])),
            ..FarmOpts::default()
        })
    };
    let events = run(
        "telnet",
        TELNET_PORT,
        COMMANDS,
        start,
        |addr, how, marks| async move {
            let mut s = connect(addr).await;
            read_until(&mut s, "ogin: ").await;
            s.write_all(format!("{USER}\r\n").as_bytes())
                .await
                .unwrap_or_else(|e| panic!("{e}"));
            read_until(&mut s, "assword: ").await;
            s.write_all(format!("{PASSWORD}\r\n").as_bytes())
                .await
                .unwrap_or_else(|e| panic!("{e}"));
            read_until(&mut s, "# ").await;
            let mut all = "sleep 3\r\n".to_owned();
            for mark in &marks {
                all.push_str(&format!("echo {mark}\r\n"));
            }
            leave(s, all.as_bytes(), how).await;
        },
    )
    .await;
    // The command in front was still running: none of those behind it was run.
    for e in events.iter().map(serde_json::Value::to_string) {
        assert!(
            !e.contains("echo mk") || e.contains("\"executed\":false"),
            "{e}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http_keeps_what_a_client_sent_before_it_left() {
    use base64::Engine as _;

    let start = || Farm::start(FarmOpts::default());
    run("http", 80, COMMANDS, start, |addr, how, marks| async move {
        let s = connect(addr).await;
        let basic = base64::engine::general_purpose::STANDARD.encode("alice:Leave-Http-1");
        let mut all = String::new();
        for (k, mark) in marks.iter().enumerate() {
            let authorization = if k == 0 {
                format!("Authorization: Basic {basic}\r\n")
            } else {
                String::new()
            };
            all.push_str(&format!(
                "GET /{mark} HTTP/1.1\r\nHost: {HOST}\r\n{authorization}\r\n"
            ));
        }
        leave(s, all.as_bytes(), how).await;
    })
    .await;
}

#[cfg(feature = "svc-tds")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tds_keeps_what_a_client_sent_before_it_left() {
    use crate::svc_tds_support::{ALPHA_SERVICE, Client, SA, TDS_PORT, login_as, tds_farm};
    use rsh_proto_tds::codec::packet::{frame, ptype};
    use rsh_proto_tds::codec::prelogin;
    use rsh_proto_tds::codec::request::encode_sql_batch;

    let start = || tds_farm(ALPHA_SERVICE);
    run(
        "tds",
        TDS_PORT,
        COMMANDS,
        start,
        |addr, how, marks| async move {
            let mut c = Client::new(connect(addr).await);
            let _ = c.prelogin(prelogin::encrypt::NOT_SUP).await;
            let (mut all, mut id) =
                frame(ptype::LOGIN7, 0, &login_as(SA.0, SA.1).encode(), 4096, 0, 2);
            for mark in &marks {
                let batch = encode_sql_batch(Some(&[]), &format!("SELECT '{mark}'"));
                let (bytes, next) = frame(ptype::SQL_BATCH, 0, &batch, 4096, 0, id);
                all.extend(bytes);
                id = next;
            }
            leave(c.io, &all, how).await;
        },
    )
    .await;
}

#[cfg(feature = "svc-ftp")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ftp_keeps_what_a_client_sent_before_it_left() {
    use crate::svc_ftp_support::{ALICE, FTP, Variant, ftp_farm};

    let start = || ftp_farm(Variant::Kestrel);
    run("ftp", FTP, COMMANDS, start, |addr, how, marks| async move {
        let mut s = connect(addr).await;
        read_until(&mut s, "\r\n").await;
        let mut all = format!("USER {}\r\nPASS {}\r\n", ALICE.0, ALICE.1);
        for mark in &marks {
            all.push_str(&format!("CWD /{mark}\r\n"));
        }
        leave(s, all.as_bytes(), how).await;
    })
    .await;
}

#[cfg(feature = "svc-mysql")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mysql_keeps_what_a_client_sent_before_it_left() {
    use crate::svc_mysql_support::{CLIENT_CAPS, LEGACY, MY, Variant, my_farm, parse_greeting};

    let start = || my_farm(Variant::B);
    run(
        "mysql",
        MY,
        COMMANDS,
        start,
        |addr, how, marks| async move {
            let mut s = connect(addr).await;
            let greeting = parse_greeting(&read_packet(&mut s).await);
            let auth =
                rsh_proto_mysql::auth::native_response(LEGACY.1.as_bytes(), &greeting.scramble);
            // Handshake response 41: no database, no connection attributes.
            let mut response = Vec::new();
            response.extend_from_slice(&(CLIENT_CAPS & !8).to_le_bytes());
            response.extend_from_slice(&16_777_216u32.to_le_bytes());
            response.push(255);
            response.extend_from_slice(&[0; 23]);
            response.extend_from_slice(LEGACY.0.as_bytes());
            response.push(0);
            response.push(u8::try_from(auth.len()).unwrap_or(0));
            response.extend_from_slice(&auth);
            response.extend_from_slice(greeting.plugin.as_bytes());
            response.push(0);
            response.push(0);
            let mut all = packet(1, &response);
            for mark in &marks {
                let mut query = vec![3u8];
                query.extend_from_slice(format!("SELECT '{mark}'").as_bytes());
                all.extend(packet(0, &query));
            }
            leave(s, &all, how).await;
        },
    )
    .await;
}

#[cfg(feature = "svc-mysql")]
async fn read_packet(s: &mut TcpStream) -> Vec<u8> {
    tokio::time::timeout(PATIENCE, async {
        let mut head = [0u8; 4];
        s.read_exact(&mut head)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let length = u32::from_le_bytes([head[0], head[1], head[2], 0]);
        let mut body = vec![0; usize::try_from(length).unwrap_or(0)];
        s.read_exact(&mut body)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        body
    })
    .await
    .unwrap_or_else(|_| panic!("no packet"))
}

#[cfg(feature = "svc-mysql")]
fn packet(sequence: u8, payload: &[u8]) -> Vec<u8> {
    let length = u32::try_from(payload.len()).unwrap_or(0).to_le_bytes();
    let mut p = vec![length[0], length[1], length[2], sequence];
    p.extend_from_slice(payload);
    p
}

#[cfg(feature = "svc-postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_keeps_what_a_client_sent_before_it_left() {
    use crate::svc_postgres_support::{PG, REPORT, Variant, pg_farm};

    /// A message with its length, after `tag` when it has one.
    fn message(tag: Option<u8>, body: &[u8]) -> Vec<u8> {
        let mut m: Vec<u8> = tag.into_iter().collect();
        let length = u32::try_from(body.len() + 4).unwrap_or(0);
        m.extend_from_slice(&length.to_be_bytes());
        m.extend_from_slice(body);
        m
    }

    let start = || pg_farm(Variant::A);
    run(
        "postgres",
        PG,
        COMMANDS,
        start,
        |addr, how, marks| async move {
            let s = connect(addr).await;
            let mut startup = 196_608u32.to_be_bytes().to_vec();
            startup
                .extend_from_slice(format!("user\0{}\0database\0appdb\0\0", REPORT.0).as_bytes());
            // `report` sends its password in clear text: nothing has to be waited for.
            let mut all = message(None, &startup);
            all.extend(message(Some(b'p'), format!("{}\0", REPORT.1).as_bytes()));
            for mark in &marks {
                all.extend(message(Some(b'Q'), format!("SELECT '{mark}'\0").as_bytes()));
            }
            leave(s, &all, how).await;
        },
    )
    .await;
}

/// Runs a mail service over TLS: reads the greeting, then sends `lines` and leaves.
#[cfg(feature = "svc-mail")]
async fn mail(addr: SocketAddr, how: Ending, greeting: &str, lines: String) {
    let mut s = tls_connect(addr, &[]).await;
    s.get_ref()
        .0
        .set_nodelay(true)
        .unwrap_or_else(|e| panic!("{e}"));
    read_until(&mut s, greeting).await;
    leave(s, lines.as_bytes(), how).await;
}

#[cfg(feature = "svc-mail")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pop3_keeps_what_a_client_sent_before_it_left() {
    use crate::svc_mail_support::{ALICE, POP3S, mail_farm};

    run(
        "pop3",
        POP3S,
        COMMANDS,
        mail_farm,
        |addr, how, marks| async move {
            let mut all = format!("USER {}\r\nPASS {}\r\n", ALICE.0, ALICE.1);
            for mark in &marks {
                all.push_str(&format!("RETR {mark}\r\n"));
            }
            mail(addr, how, "+OK", all).await;
        },
    )
    .await;
}

#[cfg(feature = "svc-mail")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn imap_keeps_what_a_client_sent_before_it_left() {
    use crate::svc_mail_support::{ALICE, IMAPS, mail_farm};

    run(
        "imap",
        IMAPS,
        COMMANDS,
        mail_farm,
        |addr, how, marks| async move {
            let mut all = format!("a LOGIN {} {}\r\n", ALICE.0, ALICE.1);
            for (k, mark) in marks.iter().enumerate() {
                all.push_str(&format!("a{k} SELECT {mark}\r\n"));
            }
            mail(addr, how, "* OK", all).await;
        },
    )
    .await;
}

/// RDP takes no command here: the login is what can be lost. A client cannot send it before
/// it has read the server's challenge; it leaves as soon as it has written its answer.
#[cfg(feature = "svc-windows")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rdp_keeps_what_a_client_sent_before_it_left() {
    use crate::svc_windows_support::{RDP, connection_request, rdp_farm};

    let start = || rdp_farm("illustrative-rdp-service-refuse.yaml");
    run("rdp", RDP, 0, start, |addr, how, _| async move {
        let mut s = connect(addr).await;
        let request = connection_request(Some("leaver"), Some(3));
        s.write_all(&request)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let mut head = [0u8; 4];
        s.read_exact(&mut head)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let length = usize::from(u16::from_be_bytes([head[2], head[3]]));
        let mut confirm = vec![0; length.saturating_sub(4)];
        s.read_exact(&mut confirm)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        nla_and_leave(s, how).await;
    })
    .await;
}

/// CredSSP up to the AUTHENTICATE leg, after which the client leaves.
#[cfg(feature = "svc-windows")]
async fn nla_and_leave(s: TcpStream, how: Ending) {
    use rsh_proto_ntlm::NegotiateFlags;
    use rsh_proto_ntlm::client::{ClientMode, NtlmClient};
    use rsh_proto_rdp::codec::ber::LengthForm;
    use rsh_proto_rdp::codec::credssp::{self, TsRequest};

    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap_or_else(|e| panic!("{e}"))
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(AcceptAny(provider)))
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from("fs-store-012.retail.example")
        .unwrap_or_else(|e| panic!("{e}"))
        .to_owned();
    let mut tls = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config))
        .connect(name, s)
        .await
        .unwrap_or_else(|e| panic!("TLS handshake: {e}"));
    let encode = |request: &TsRequest| {
        credssp::encode_ts_request(
            request,
            &credssp::TsRequestEncoding {
                length_form: LengthForm::Minimal,
                error_code: credssp::ErrorCodeEncoding::Signed,
            },
        )
        .unwrap_or_else(|e| panic!("{e:?}"))
    };
    let mut client = NtlmClient::new(
        "leaver",
        "CORP",
        "Leave-Rdp-1",
        ClientMode::NtlmV2,
        NegotiateFlags(0xe208_8297),
    );
    let negotiate = encode(&TsRequest {
        version: 6,
        nego_tokens: vec![client.negotiate()],
        ..TsRequest::default()
    });
    tls.write_all(&negotiate)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let challenge =
        credssp::decode_ts_request(&read_der(&mut tls).await).unwrap_or_else(|e| panic!("{e:?}"));
    let token = challenge
        .nego_tokens
        .first()
        .cloned()
        .unwrap_or_else(|| panic!("no challenge: {challenge:?}"));
    let authenticate = client
        .authenticate(&token)
        .unwrap_or_else(|e| panic!("{e}"));
    let answer = encode(&TsRequest {
        version: 6,
        nego_tokens: vec![authenticate],
        pub_key_auth: Some(vec![0x5a; 48]),
        client_nonce: Some(vec![0xa5; 32]),
        ..TsRequest::default()
    });
    leave(tls, &answer, how).await;
}

/// One DER element.
#[cfg(feature = "svc-windows")]
async fn read_der<S: AsyncRead + Unpin>(s: &mut S) -> Vec<u8> {
    tokio::time::timeout(PATIENCE, async {
        let mut der = vec![0; 2];
        s.read_exact(&mut der)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let mut length = usize::from(der[1]);
        if der[1] & 0x80 != 0 {
            let mut octets = vec![0; usize::from(der[1] & 0x7f)];
            s.read_exact(&mut octets)
                .await
                .unwrap_or_else(|e| panic!("{e}"));
            length = octets.iter().fold(0, |a, b| a * 256 + usize::from(*b));
            der.extend(octets);
        }
        let mut body = vec![0; length];
        s.read_exact(&mut body)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        der.extend(body);
        der
    })
    .await
    .unwrap_or_else(|_| panic!("no answer"))
}
