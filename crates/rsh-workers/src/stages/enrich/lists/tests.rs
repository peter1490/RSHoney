//! The list fetcher against a local HTTPS server: which locations it fetches, what it does
//! with certificates, redirects, validators, sizes and a server that stops answering.

use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use rsh_enrich::{FetchError, FetchRequest, FetchResponse, ListFetcher};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

use super::{HttpsListFetcher, ListFetchConfig};

const BODY: &[u8] = b"192.0.2.0/24\n198.51.100.7\n";

/// A server on 127.0.0.1 with a self-signed certificate. It records each request head.
struct Server {
    base: String,
    seen: Arc<Mutex<Vec<String>>>,
    ca_file: tempfile::NamedTempFile,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Server {
    async fn start() -> Self {
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
        let ca_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(ca_file.path(), cert.cert.pem()).unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!(
            "https://127.0.0.1:{}",
            listener.local_addr().unwrap().port()
        );
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (acceptor, log) = (acceptor.clone(), log.clone());
                tokio::spawn(async move {
                    let Ok(mut io) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut head = Vec::new();
                    let mut b = [0u8; 1024];
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                        match io.read(&mut b).await {
                            Ok(n) if n > 0 => head.extend_from_slice(&b[..n]),
                            _ => return,
                        }
                    }
                    let head = String::from_utf8_lossy(&head).into_owned();
                    let path = head.split_whitespace().nth(1).unwrap_or("").to_owned();
                    let unchanged = head.to_ascii_lowercase().contains("if-none-match: \"v1\"");
                    log.lock().push(head);
                    let _ = respond(&mut io, &path, unchanged).await;
                    let _ = io.shutdown().await;
                });
            }
        });
        Self {
            base,
            seen,
            ca_file,
            task,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    /// A fetcher trusting this server, allowed the given paths.
    fn fetcher(&self, paths: &[&str]) -> HttpsListFetcher {
        let cfg = ListFetchConfig {
            ca_file: Some(self.ca_file.path().to_path_buf()),
            timeout_ms: 2000,
            max_bytes: 4096,
            ..ListFetchConfig::default()
        };
        HttpsListFetcher::new(&cfg, paths.iter().map(|p| self.url(p))).unwrap()
    }

    fn requests(&self) -> Vec<String> {
        self.seen.lock().clone()
    }
}

async fn respond(
    io: &mut (impl AsyncWriteExt + Unpin),
    path: &str,
    unchanged: bool,
) -> std::io::Result<()> {
    let head = |status: &str, extra: &str| {
        format!("HTTP/1.1 {status}\r\nConnection: close\r\n{extra}\r\n").into_bytes()
    };
    let path = path.split('?').next().unwrap_or(path);
    match path {
        "/list" if unchanged => io.write_all(&head("304 Not Modified", "")).await?,
        "/list" => {
            let extra = format!(
                "Content-Length: {}\r\nETag: \"v1\"\r\nLast-Modified: Mon, 14 Dec 2026 03:00:00 GMT\r\n",
                BODY.len()
            );
            io.write_all(&head("200 OK", &extra)).await?;
            io.write_all(BODY).await?;
        }
        "/long-etag" => {
            let extra = format!(
                "Content-Length: {}\r\nETag: \"{}\"\r\n",
                BODY.len(),
                "e".repeat(1000)
            );
            io.write_all(&head("200 OK", &extra)).await?;
            io.write_all(BODY).await?;
        }
        "/moved" => {
            io.write_all(&head(
                "302 Found",
                "Location: /list\r\nContent-Length: 0\r\n",
            ))
            .await?;
        }
        "/error" => {
            io.write_all(&head("500 Internal Server Error", "Content-Length: 0\r\n"))
                .await?;
        }
        "/declared-large" => {
            io.write_all(&head("200 OK", "Content-Length: 1000000\r\n"))
                .await?;
            io.flush().await?;
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
        "/endless" => {
            io.write_all(&head("200 OK", "Transfer-Encoding: chunked\r\n"))
                .await?;
            let chunk = [b'1'; 1000];
            loop {
                io.write_all(b"3e8\r\n").await?;
                io.write_all(&chunk).await?;
                io.write_all(b"\r\n").await?;
            }
        }
        "/stalls" => {
            io.write_all(&head("200 OK", "Content-Length: 100\r\n"))
                .await?;
            io.write_all(b"192.0.2.1\n").await?;
            io.flush().await?;
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
        _ => {
            io.write_all(&head("404 Not Found", "Content-Length: 0\r\n"))
                .await?;
        }
    }
    io.flush().await
}

fn request(location: String) -> FetchRequest {
    FetchRequest {
        list: "scanners".into(),
        location,
        etag: None,
        last_modified: None,
        max_bytes: 1 << 20,
    }
}

fn failure(r: Result<FetchResponse, FetchError>) -> String {
    match r {
        Err(FetchError::Failed(s)) => s,
        other => panic!("{other:?}"),
    }
}

#[test]
fn only_https_locations_are_accepted() {
    let cfg = ListFetchConfig::default();
    for bad in [
        "http://lists.invalid/a",
        "ftp://lists.invalid/a",
        "file:///etc/passwd",
        "gopher://lists.invalid/",
        "https://",
        "lists.invalid/a",
        "",
    ] {
        assert!(
            HttpsListFetcher::new(&cfg, [bad.to_owned()]).is_err(),
            "{bad:?}"
        );
    }
    let dev = ListFetchConfig {
        allow_http: true,
        ..ListFetchConfig::default()
    };
    assert!(HttpsListFetcher::new(&dev, ["http://lists.invalid/a".to_owned()]).is_ok());
    assert!(HttpsListFetcher::new(&dev, ["file:///etc/passwd".to_owned()]).is_err());
    for zero in [
        ListFetchConfig {
            timeout_ms: 0,
            ..cfg.clone()
        },
        ListFetchConfig {
            max_bytes: 0,
            ..cfg.clone()
        },
    ] {
        assert!(HttpsListFetcher::new(&zero, []).is_err());
    }
}

#[tokio::test]
async fn the_user_agent_is_neutral_by_default_and_configurable() {
    let server = Server::start().await;
    let fetch = async |user_agent: Option<&str>| {
        let mut cfg = ListFetchConfig {
            ca_file: Some(server.ca_file.path().to_path_buf()),
            ..ListFetchConfig::default()
        };
        if let Some(u) = user_agent {
            cfg.user_agent = u.to_owned();
        }
        let f = HttpsListFetcher::new(&cfg, [server.url("/list")]).unwrap();
        f.fetch(&request(server.url("/list"))).await.unwrap();
        let head = server.requests().pop().unwrap().to_ascii_lowercase();
        head.lines()
            .find_map(|l| l.strip_prefix("user-agent:"))
            .map(|v| v.trim().to_owned())
    };
    let default = fetch(None).await.unwrap();
    assert_eq!(default, "http-client");
    for name in ["rsh", "honey", "decoy", "worker", "sensor", "trap"] {
        assert!(!default.contains(name), "{default}");
    }
    assert_eq!(
        fetch(Some("Acme-Proxy/2")).await.as_deref(),
        Some("acme-proxy/2")
    );
    assert_eq!(fetch(Some("")).await, None);
    // A value no header can carry is refused at start.
    let bad = ListFetchConfig {
        user_agent: "a\r\nX-Other: 1".into(),
        ..ListFetchConfig::default()
    };
    assert!(HttpsListFetcher::new(&bad, []).is_err());
}

#[tokio::test]
async fn content_is_fetched_once_and_revalidated_with_its_validators() {
    let server = Server::start().await;
    let f = server.fetcher(&["/list", "/long-etag"]);
    let got = f.fetch(&request(server.url("/list"))).await.unwrap();
    let FetchResponse::Content {
        body,
        etag,
        last_modified,
    } = got
    else {
        panic!("{got:?}");
    };
    assert_eq!(body, BODY);
    assert_eq!(etag.as_deref(), Some("\"v1\""));
    let mut again = request(server.url("/list"));
    again.etag = etag;
    again.last_modified = last_modified;
    assert_eq!(f.fetch(&again).await.unwrap(), FetchResponse::NotModified);
    let second = server.requests()[1].to_ascii_lowercase();
    assert!(second.contains("if-none-match: \"v1\""), "{second}");
    assert!(
        second.contains("if-modified-since: mon, 14 dec 2026"),
        "{second}"
    );
    assert!(!second.contains("referer"), "{second}");

    // A validator too long to keep is dropped, not stored.
    let got = f.fetch(&request(server.url("/long-etag"))).await.unwrap();
    assert!(
        matches!(&got, FetchResponse::Content { etag: None, .. }),
        "{got:?}"
    );
}

#[tokio::test]
async fn nothing_but_a_configured_location_is_fetched() {
    let server = Server::start().await;
    let f = server.fetcher(&["/list"]);
    for other in ["/list?x=1", "/other", "/list/"] {
        let e = failure(f.fetch(&request(server.url(other))).await);
        assert!(e.contains("not a configured"), "{e}");
    }
    assert!(server.requests().is_empty());
}

#[tokio::test]
async fn redirects_and_error_statuses_are_failures() {
    let server = Server::start().await;
    let f = server.fetcher(&["/moved", "/error", "/list"]);
    let e = failure(f.fetch(&request(server.url("/moved"))).await);
    assert!(e.contains("302"), "{e}");
    assert_eq!(server.requests().len(), 1, "the redirect was not followed");
    let e = failure(f.fetch(&request(server.url("/error"))).await);
    assert!(e.contains("500"), "{e}");
}

#[tokio::test]
async fn an_untrusted_certificate_is_refused_and_no_url_is_repeated() {
    let server = Server::start().await;
    let location = server.url("/list?token=s3cret-token");
    let f = HttpsListFetcher::new(&ListFetchConfig::default(), [location.clone()]).unwrap();
    let e = failure(f.fetch(&request(location)).await);
    assert!(!e.contains("s3cret") && !e.contains("127.0.0.1:"), "{e}");
    assert!(server.requests().is_empty(), "no request without TLS");

    // Nobody listening.
    let location = "https://127.0.0.1:1/list?token=s3cret-token".to_owned();
    let f = HttpsListFetcher::new(&ListFetchConfig::default(), [location.clone()]).unwrap();
    let e = failure(f.fetch(&request(location)).await);
    assert!(!e.contains("s3cret"), "{e}");
}

#[tokio::test]
async fn a_body_over_the_limit_is_not_read_to_the_end() {
    // Both servers would hold the connection far past the 2 s deadline: an answer of
    // `TooLarge`, not `timed out`, means the fetcher did not wait for them.
    let server = Server::start().await;
    let f = server.fetcher(&["/declared-large", "/endless", "/list"]);
    for path in ["/declared-large", "/endless"] {
        // The fetcher's own cap (4096) is below the list's.
        let got = f.fetch(&request(server.url(path))).await;
        assert_eq!(got, Err(FetchError::TooLarge(4096)), "{path}");
    }
    let mut small = request(server.url("/list"));
    small.max_bytes = 10;
    assert_eq!(f.fetch(&small).await, Err(FetchError::TooLarge(10)));
}

#[tokio::test]
async fn a_server_that_stops_answering_meets_the_deadline() {
    let server = Server::start().await;
    let f = server.fetcher(&["/stalls"]);
    let e = failure(f.fetch(&request(server.url("/stalls"))).await);
    assert!(e.contains("timed out"), "{e}");
}

#[test]
fn a_bad_ca_file_is_refused_at_construction() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = |p: std::path::PathBuf| ListFetchConfig {
        ca_file: Some(p),
        ..ListFetchConfig::default()
    };
    assert!(HttpsListFetcher::new(&cfg(dir.path().join("absent.pem")), []).is_err());
    let big = dir.path().join("big.pem");
    std::fs::write(&big, vec![b'a'; (1 << 20) + 1]).unwrap();
    assert!(HttpsListFetcher::new(&cfg(big), []).is_err());
    let broken = dir.path().join("broken.pem");
    std::fs::write(
        &broken,
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    assert!(HttpsListFetcher::new(&cfg(broken), []).is_err());
}
