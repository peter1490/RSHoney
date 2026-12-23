//! The multipart copy (`UploadPartCopy`): against an in-process double that records what the
//! client asks, and, when Docker and the image are there, against RustFS.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_base::SystemEnv;
use rsh_core::ports::ObjectStore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::*;
use crate::Secret;

#[path = "../../../tests/common/docker.rs"]
mod docker;

const GIB: u64 = 1 << 30;

#[derive(Clone, Debug)]
struct Seen {
    method: String,
    path: String,
    query: Vec<(String, String)>,
    headers: Vec<(String, String)>,
    body: String,
}

impl Seen {
    fn q(&self, name: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    fn kind(&self) -> &'static str {
        match self.method.as_str() {
            "POST" if self.q("uploads").is_some() => "create",
            "PUT" if self.q("partNumber").is_some() => "part",
            "POST" if self.q("uploadId").is_some() => "complete",
            "DELETE" if self.q("uploadId").is_some() => "abort",
            _ => "other",
        }
    }
}

/// What the double answers: status and body.
type Script = Arc<dyn Fn(&Seen) -> Option<(u16, String)> + Send + Sync>;

struct Double {
    port: u16,
    seen: Arc<Mutex<Vec<Seen>>>,
}

fn usual(r: &Seen) -> (u16, String) {
    match r.kind() {
        "create" => (
            200,
            "<InitiateMultipartUploadResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
             <Bucket>b</Bucket><Key>k</Key>\
             <UploadId>up-1</UploadId></InitiateMultipartUploadResult>"
                .into(),
        ),
        "part" => (
            200,
            format!(
                "<CopyPartResult><ETag>&quot;etag-{}&quot;</ETag></CopyPartResult>",
                r.q("partNumber").unwrap_or("")
            ),
        ),
        "complete" => (200, "<CompleteMultipartUploadResult/>".into()),
        _ => (204, String::new()),
    }
}

async fn serve(mut io: tokio::net::TcpStream, seen: Arc<Mutex<Vec<Seen>>>, script: Script) {
    let mut buf = Vec::new();
    loop {
        let head_end = loop {
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
            let mut chunk = [0u8; 4096];
            match io.read(&mut chunk).await {
                Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                _ => return,
            }
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
        let mut lines = head.split("\r\n");
        let mut first = lines.next().unwrap_or_default().split(' ');
        let method = first.next().unwrap_or_default().to_owned();
        let target = first.next().unwrap_or_default();
        let url = url::Url::parse(&format!("http://double{target}")).expect("request target");
        let headers: Vec<(String, String)> = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_owned()))
            .collect();
        let length: usize = headers
            .iter()
            .find(|(k, _)| k == "content-length")
            .and_then(|(_, v)| v.parse().ok())
            .unwrap_or(0);
        while buf.len() < head_end + length {
            let mut chunk = [0u8; 4096];
            match io.read(&mut chunk).await {
                Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                _ => return,
            }
        }
        let request = Seen {
            method,
            path: url.path().to_owned(),
            query: url
                .query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect(),
            headers,
            body: String::from_utf8_lossy(&buf[head_end..head_end + length]).into_owned(),
        };
        buf.drain(..head_end + length);
        let (status, body) = script(&request).unwrap_or_else(|| usual(&request));
        let head_only = request.method == "HEAD";
        seen.lock().push(request);
        // A HEAD answer says how long the object is and carries none of it.
        let answer = format!(
            "HTTP/1.1 {status} X\r\ncontent-length: {}\r\n\r\n{}",
            body.len(),
            if head_only { "" } else { body.as_str() }
        );
        if io.write_all(answer.as_bytes()).await.is_err() {
            return;
        }
    }
}

async fn double(script: Script) -> Double {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let kept = seen.clone();
    tokio::spawn(async move {
        while let Ok((io, _)) = listener.accept().await {
            tokio::spawn(serve(io, kept.clone(), script.clone()));
        }
    });
    Double { port, seen }
}

fn store(port: u16) -> S3ObjectStore {
    let cfg = S3Config {
        endpoint: format!("http://127.0.0.1:{port}"),
        access_key_id: "rsh-store-access".into(),
        secret_access_key: Secret::new("rsh-store-secret-key"),
        request_timeout_ms: 20_000,
        ..S3Config::default()
    };
    S3ObjectStore::new(&cfg, ObjectKind::Capture, Arc::new(SystemEnv::new())).unwrap()
}

fn kinds(d: &Double) -> Vec<&'static str> {
    d.seen.lock().iter().map(Seen::kind).collect()
}

#[tokio::test]
async fn a_large_object_is_copied_in_ranges_that_cover_it_exactly() {
    let d = double(Arc::new(|_| None)).await;
    let size = 5 * GIB + 3;
    store(d.port)
        .copy_multipart("staging/a b", "objects/x", size)
        .await
        .unwrap();
    let seen = d.seen.lock().clone();
    assert_eq!(
        seen.iter().map(Seen::kind).collect::<Vec<_>>(),
        [
            "create", "part", "part", "part", "part", "part", "part", "complete"
        ]
    );
    let bucket = &S3Config::default().buckets.captures;
    assert!(
        seen.iter()
            .all(|r| r.path == format!("/{bucket}/objects/x"))
    );
    // Nothing marks the new object to expire.
    assert_eq!(seen[0].header("x-amz-tagging"), None);
    let mut next = 0u64;
    for (i, part) in seen[1..7].iter().enumerate() {
        assert_eq!(part.q("partNumber"), Some((i + 1).to_string().as_str()));
        assert_eq!(part.q("uploadId"), Some("up-1"));
        assert_eq!(
            part.header("x-amz-copy-source"),
            Some(format!("/{bucket}/staging/a%20b").as_str())
        );
        let (from, to) = part
            .header("x-amz-copy-source-range")
            .and_then(|r| r.strip_prefix("bytes="))
            .and_then(|r| r.split_once('-'))
            .expect("a range");
        let (from, to): (u64, u64) = (from.parse().unwrap(), to.parse().unwrap());
        assert_eq!(from, next, "no gap, no overlap");
        assert!(to >= from && to - from < GIB);
        next = to + 1;
    }
    assert_eq!(next, size);
    for n in 1..=6 {
        assert!(
            seen[7].body.contains(&format!("etag-{n}")),
            "{}",
            seen[7].body
        );
    }
    assert!(!seen[7].body.contains("&amp;quot;"), "{}", seen[7].body);
}

#[tokio::test]
async fn a_failed_part_or_completion_aborts_the_upload() {
    let error = |code: &str| format!("<Error><Code>{code}</Code></Error>");
    for (status, code, when) in [
        (200, "InternalError", "part"),
        (200, "NoSuchKey", "part"),
        (403, "AccessDenied", "part"),
        (200, "InternalError", "complete"),
        (400, "InvalidPart", "complete"),
    ] {
        let body = error(code);
        let d = double(Arc::new(move |r: &Seen| {
            let hit = r.kind() == when && r.q("partNumber").is_none_or(|n| n == "2");
            hit.then(|| (status, body.clone()))
        }))
        .await;
        let e = store(d.port)
            .copy_multipart("a", "b", 2 * GIB + 1)
            .await
            .unwrap_err();
        let expected = match (status, code) {
            (200, "InternalError") => matches!(e, StoreError::Unavailable(_)),
            (403, _) => matches!(e, StoreError::Forbidden(_)),
            _ => matches!(e, StoreError::Rejected(_)),
        };
        assert!(expected, "{status} {code} at {when}: {e:?}");
        let k = kinds(&d);
        assert_eq!(k.last(), Some(&"abort"), "{when} {code}: {k:?}");
        if when == "part" {
            assert!(!k.contains(&"complete"), "{k:?}");
            assert_eq!(k.iter().filter(|x| **x == "part").count(), 2, "{k:?}");
        }
    }
}

#[tokio::test]
async fn sizes_that_cannot_be_copied_are_refused() {
    let d = double(Arc::new(|_| None)).await;
    let s = store(d.port);
    assert!(s.copy_multipart("a", "b", 0).await.is_err());
    let e = s.copy_multipart("a", "b", u64::MAX).await.unwrap_err();
    assert!(matches!(e, StoreError::LimitExceeded { .. }), "{e:?}");
    assert!(kinds(&d).is_empty());
}

/// The farm's user may write under `sha256/` and `staging/` only (`deploy/compose`): the mark
/// of a re-offer has to be there, or every upload of bytes the store holds would fail.
#[tokio::test]
async fn the_re_offer_mark_is_within_what_the_farm_may_write() {
    let data = Bytes::from_static(b"a recording");
    let size = data.len();
    let d = double(Arc::new(move |r: &Seen| match r.method.as_str() {
        "HEAD" => Some((200, "x".repeat(size))),
        "PUT" if !r.path.contains("/sha256/") && !r.path.contains("/staging/") => {
            Some((403, "<Error><Code>AccessDenied</Code></Error>".into()))
        }
        "PUT" => Some((200, String::new())),
        _ => None,
    }))
    .await;
    store(d.port).put(data.clone()).await.unwrap();
    let written: Vec<String> = d
        .seen
        .lock()
        .iter()
        .filter(|r| r.method == "PUT")
        .map(|r| r.path.clone())
        .collect();
    let hex = Sha256Digest::of(&data).to_hex();
    let bucket = &S3Config::default().buckets.captures;
    assert_eq!(
        written,
        [format!("/{bucket}/sha256/{}/{hex}.seen", &hex[..2])]
    );
}

/// A mark that cannot be written must not stop an upload: the object is written again, which
/// renews the date retention reads.
#[tokio::test]
async fn a_refused_re_offer_mark_writes_the_object_again() {
    let data = Bytes::from_static(b"a recording");
    let size = data.len();
    let d = double(Arc::new(move |r: &Seen| match r.method.as_str() {
        "HEAD" => Some((200, "x".repeat(size))),
        "PUT" if r.path.ends_with(".seen") => {
            Some((403, "<Error><Code>AccessDenied</Code></Error>".into()))
        }
        "PUT" => Some((200, String::new())),
        _ => None,
    }))
    .await;
    store(d.port).put(data.clone()).await.unwrap();
    let written: Vec<(String, String)> = d
        .seen
        .lock()
        .iter()
        .filter(|r| r.method == "PUT")
        .map(|r| (r.path.clone(), r.body.clone()))
        .collect();
    assert_eq!(written.len(), 2, "{written:?}");
    assert!(written[0].0.ends_with(".seen"));
    assert_eq!(format!("{}.seen", written[1].0), written[0].0);
    assert_eq!(written[1].1, "a recording");
}

/// The same requests against RustFS, with parts small enough to need three of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_multipart_copy_on_a_real_server_keeps_the_bytes() {
    let Some(container) = docker::start(
        "s3-copy",
        docker::RUSTFS_IMAGE,
        &[
            ("RUSTFS_ACCESS_KEY", "rsh-store-access"),
            ("RUSTFS_SECRET_KEY", "rsh-store-secret-key"),
            ("RUSTFS_REGION", "us-east-1"),
            ("RUSTFS_VOLUMES", "/data"),
            ("RUSTFS_ADDRESS", "0.0.0.0:9000"),
            ("RUSTFS_CONSOLE_ENABLE", "false"),
            ("RUSTFS_OBS_LOGGER_LEVEL", "warn"),
        ],
        &["--memory", "512m", "-v", "/data"],
        9000,
        &[],
    ) else {
        return;
    };
    let s = store(container.host_port);
    let probe = &s;
    // A server that answers is not ready yet: it answers 503 until its volumes are.
    let ready = docker::wait_until(Duration::from_secs(60), || async move {
        probe.ensure_bucket().await.is_ok()
    })
    .await;
    assert!(ready, "rustfs did not start:\n{}", docker::logs(&container));

    let data: Bytes = (0..(12u32 << 20))
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8)
        .collect::<Vec<_>>()
        .into();
    let stored = s.put(data.clone()).await.unwrap();
    let from = s.key(&stored.sha256);
    let to = "copies/whole";
    s.copy_in_parts(&from, to, data.len() as u64, MIN_PART)
        .await
        .unwrap();
    assert_eq!(
        s.head_key(to).await.unwrap().map(|(size, _)| size),
        Some(data.len() as u64)
    );
    let url = s.bucket.object_url(to);
    let got = s
        .expect_success(Request::new("get", Method::Get, url))
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert!(
        got == data,
        "the copy has the bytes of the source, in order"
    );

    // A source that is not there leaves nothing behind.
    let e = s
        .copy_in_parts("copies/none", "copies/other", MIN_PART * 2, MIN_PART)
        .await;
    assert!(e.is_err());
    assert_eq!(s.head_key("copies/other").await.unwrap(), None);
}
