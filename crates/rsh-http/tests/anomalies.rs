//! Every anomaly class: detected by the parser, raw bytes preserved, serde round trip.
//!
//! `IncompleteAtTimeout` and `IncompleteAtEof` need a connection; `tests/engine.rs` covers
//! them.

use rsh_http::*;

type Check = fn(&Anomaly) -> bool;

struct Case {
    name: &'static str,
    input: &'static [u8],
    policy: fn(&mut ConnPolicy),
    check: Check,
}

fn none(_: &mut ConnPolicy) {}

fn small_limits(p: &mut ConnPolicy) {
    p.limits.max_request_line = 32;
    p.limits.max_header_line = 32;
    p.limits.max_headers = 3;
    p.limits.max_head = 64;
    p.limits.max_body = 4;
    p.limits.max_chunk_line = 8;
    p.limits.max_trailers = 8;
}

fn no_http09(p: &mut ConnPolicy) {
    p.parse.http09_simple_request = false;
}

fn cutoff(p: &mut ConnPolicy) {
    p.non_http.cutoff_on_invalid_method_byte = true;
}

fn tiny_anomaly_list(p: &mut ConnPolicy) {
    p.limits.max_anomalies = 2;
}

macro_rules! case {
    ($name:literal, $input:expr, $pat:pat) => {
        Case {
            name: $name,
            input: $input,
            policy: none,
            check: |a| matches!(a, $pat),
        }
    };
    ($name:literal, $input:expr, $policy:expr, $pat:pat) => {
        Case {
            name: $name,
            input: $input,
            policy: $policy,
            check: |a| matches!(a, $pat),
        }
    };
}

fn cases() -> Vec<Case> {
    use Anomaly::*;
    vec![
        case!("leading empty lines", b"\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n", LeadingEmptyLines { count: 2 }),
        case!("bare lf", b"GET / HTTP/1.1\nHost: a\n\n", BareLf { offset: 14 }),
        case!("bare cr", b"GET / HTTP/1.1\r\nHost: a\rb\r\n\r\n", BareCr { offset: 23 }),
        case!("empty method", b" / HTTP/1.1\r\nHost: a\r\n\r\n", EmptyMethod),
        case!("invalid method byte", b"G<T / HTTP/1.1\r\nHost: a\r\n\r\n", InvalidMethodByte { offset: 1, byte: b'<' }),
        case!("nul in method", b"G\0T / HTTP/1.1\r\nHost: a\r\n\r\n", InvalidMethodByte { offset: 1, byte: 0 }),
        case!("missing target", b"GET\r\n\r\n", MissingTarget),
        case!("request line whitespace", b"GET\t/ HTTP/1.1\r\nHost: a\r\n\r\n", RequestLineWhitespace { offset: 3 }),
        case!("whitespace in target", b"GET /a b HTTP/1.1\r\nHost: a\r\n\r\n", WhitespaceInTarget { offset: 6 }),
        case!("invalid target byte", b"GET /\x01 HTTP/1.1\r\nHost: a\r\n\r\n", InvalidTargetByte { offset: 5, byte: 1 }),
        case!("absolute form", b"GET http://a/ HTTP/1.1\r\nHost: a\r\n\r\n", AbsoluteFormTarget),
        case!("authority form", b"CONNECT a:443 HTTP/1.1\r\nHost: a\r\n\r\n", AuthorityFormTarget { method_is_connect: true }),
        case!("authority form without connect", b"GET a:443 HTTP/1.1\r\nHost: a\r\n\r\n", AuthorityFormTarget { method_is_connect: false }),
        case!("asterisk form", b"GET * HTTP/1.1\r\nHost: a\r\n\r\n", AsteriskFormTarget { method_is_options: false }),
        case!("unrecognised target", b"GET index HTTP/1.1\r\nHost: a\r\n\r\n", UnrecognisedTargetForm),
        case!("connect without authority", b"CONNECT / HTTP/1.1\r\nHost: a\r\n\r\n", ConnectWithoutAuthority),
        case!("missing version", b"GET /\r\nHost: a\r\n\r\n", no_http09, MissingVersion),
        case!("http/0.9", b"GET /\r\n", Http09SimpleRequest),
        case!("bad version", b"GET / HTTP/1.1x\r\nHost: a\r\n\r\n", BadVersion { .. }),
        case!("lower-case version", b"GET / http/1.1\r\nHost: a\r\n\r\n", BadVersion { .. }),
        case!("unusual version", b"GET / HTTP/3.0\r\nHost: a\r\n\r\n", UnusualVersion { major: 3, minor: 0 }),
        case!("http/2 preface", b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", Http2Preface),
        case!("obs-fold", b"GET / HTTP/1.1\r\nHost: a\r\nX: 1\r\n 2\r\n\r\n", ObsFold { header: 1, .. }),
        case!("continuation without header", b"GET / HTTP/1.0\r\n x\r\n\r\n", ContinuationWithoutHeader { header: 0, .. }),
        case!("missing colon", b"GET / HTTP/1.1\r\nHost: a\r\nNoColon\r\n\r\n", MissingColon { header: 1 }),
        case!("empty header name", b"GET / HTTP/1.1\r\nHost: a\r\n: v\r\n\r\n", EmptyHeaderName { header: 1 }),
        case!("whitespace before colon", b"GET / HTTP/1.1\r\nHost : a\r\n\r\n", WhitespaceBeforeColon { header: 0 }),
        case!("invalid header name byte", b"GET / HTTP/1.1\r\nHost: a\r\nX(Y: 1\r\n\r\n", InvalidHeaderNameByte { header: 1, byte: b'(', .. }),
        case!("nul in header value", b"GET / HTTP/1.1\r\nHost: a\r\nX: a\0b\r\n\r\n", InvalidHeaderValueByte { header: 1, byte: 0, .. }),
        case!("missing host", b"GET / HTTP/1.1\r\n\r\n", MissingHost),
        case!("duplicate host", b"GET / HTTP/1.1\r\nHost: a\r\nhost: b\r\n\r\n", DuplicateHost { count: 2 }),
        case!("invalid content-length", b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1e3\r\n\r\n", InvalidContentLength { header: 1, .. }),
        case!("duplicate content-length", b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx", DuplicateContentLength { count: 2 }),
        case!("conflicting content-length", b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n", ConflictingContentLength { .. }),
        case!("cl with te", b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", ContentLengthWithTransferEncoding),
        case!("te not chunked", b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n", TransferEncodingNotChunked { .. }),
        case!("chunked repeated", b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", ChunkedRepeated),
        case!("unknown coding", b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: br, chunked\r\n\r\n0\r\n\r\n", UnknownTransferCoding { .. }),
        case!("non-canonical te", b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: \tchunked\r\n\r\n0\r\n\r\n", NonCanonicalTransferEncoding { .. }),
        case!("te in http/1.0", b"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", TransferEncodingInHttp10),
        case!("unknown expectation", b"POST / HTTP/1.1\r\nHost: a\r\nExpect: 102-processing\r\n\r\n", UnknownExpectation { .. }),
        case!("request line too long", b"GET /aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa HTTP/1.1\r\n\r\n", small_limits, RequestLineTooLong { limit: 32 }),
        case!("header line too long", b"GET / HTTP/1.1\r\nX: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n\r\n", small_limits, HeaderLineTooLong { line: 0, limit: 32 }),
        case!("too many headers", b"GET / HTTP/1.1\r\nA: 1\r\nB: 2\r\nC: 3\r\nD: 4\r\n\r\n", small_limits, TooManyHeaders { limit: 3 }),
        case!("head too large", b"GET / HTTP/1.1\r\nAaaaaaaaaaaaaaaaaa: 1\r\nBbbbbbbbbbbbbbbbbb: 2\r\nCcccccccccccccccc: 3\r\n\r\n", small_limits, HeadTooLarge { limit: 64 }),
        case!("body too large", b"POST / HTTP/1.1\r\nContent-Length: 10\r\n\r\n0123456789", small_limits, BodyTooLarge { limit: 4, declared: Some(10) }),
        case!("trailers too large", b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Long: trailer\r\n\r\n", small_limits, TrailersTooLarge { limit: 8 }),
        case!("bad chunk size", b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nxyz\r\n", BadChunkSize { offset: 0 }),
        case!("chunk size overflow", b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n10000000000000000\r\n", ChunkSizeOverflow { offset: 0 }),
        case!("chunk line too long", b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n1;aaaaaaaaaaaa\r\n", small_limits, ChunkLineTooLong { offset: 0, limit: 8 }),
        case!("chunk size whitespace", b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n1 \r\na\r\n0\r\n\r\n", ChunkSizeWhitespace { offset: 1 }),
        case!("chunk extension", b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n1;x\r\na\r\n0\r\n\r\n", ChunkExtension { offset: 1 }),
        case!("chunk missing crlf", b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nab\r\n", ChunkMissingCrlf { offset: 4 }),
        case!("chunk bare lf", b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n1\na\r\n0\r\n\r\n", ChunkBareLf { offset: 1 }),
        case!("tls", &[0x16, 0x03, 0x01, 0x00, 0x01, 0x01], NonHttp(NonHttpKind::Tls { .. })),
        case!("sslv2", &[0x80, 0x2e, 0x01, 0x00, 0x02, 0x00], NonHttp(NonHttpKind::SslV2)),
        case!("ssh", b"SSH-2.0-client\r\n", NonHttp(NonHttpKind::Ssh)),
        case!("tpkt", &[0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0], NonHttp(NonHttpKind::Tpkt)),
        case!("smb", &[0x00, 0x00, 0x00, 0x45, 0xff, b'S', b'M', b'B', 0x72], NonHttp(NonHttpKind::Smb)),
        case!("binary", b"\x7f\x45\x4c\x46", NonHttp(NonHttpKind::Binary { first_byte: 0x7f })),
        case!("cutoff", b"GE{T / HTTP/1.1\r\n", cutoff, InvalidMethodByte { offset: 2, byte: b'{' }),
        case!("pipelined", b"GET / HTTP/1.1\r\nHost: a\r\n\r\nGET /2 HTTP/1.1\r\n", PipelinedData { len: 17 }),
        case!("trailing garbage", b"GET / HTTP/1.1\r\nHost: a\r\n\r\n\x00\x01", TrailingGarbage { len: 2 }),
        case!("truncated list", b"G<<<<T / HTTP/1.1\r\nHost: a\r\n\r\n", tiny_anomaly_list, AnomaliesTruncated { dropped: 2 }),
    ]
}

fn concat(head: &RequestHead) -> Vec<u8> {
    let mut v = head.leading.to_vec();
    v.extend_from_slice(&head.request_line);
    for h in &head.headers {
        v.extend_from_slice(&h.raw);
    }
    v.extend_from_slice(&head.terminator);
    v
}

#[test]
fn every_anomaly_class_is_detected_and_lossless() {
    let mut failures = Vec::new();
    for case in cases() {
        let mut policy = ConnPolicy::default();
        (case.policy)(&mut policy);
        let parsed = parse_request(case.input, &policy);
        let anomalies: Vec<Anomaly> = match &parsed {
            Parsed::Request { request, consumed } => {
                // Lossless: the head views and the body rebuild the consumed bytes.
                assert_eq!(
                    concat(&request.head),
                    request.head.raw.as_slice(),
                    "{}",
                    case.name
                );
                let mut whole = request.head.raw.to_vec();
                whole.extend_from_slice(&request.body.raw);
                assert_eq!(whole, &case.input[..*consumed], "{}", case.name);
                let json = serde_json::to_string(request).unwrap();
                assert_eq!(
                    &serde_json::from_str::<Request>(&json).unwrap(),
                    &**request,
                    "{}",
                    case.name
                );
                request.anomalies.clone()
            }
            Parsed::Unparseable(u) => {
                assert_eq!(u.raw, case.input, "{}", case.name);
                let json = serde_json::to_string(u).unwrap();
                assert_eq!(
                    &serde_json::from_str::<Unparseable>(&json).unwrap(),
                    &**u,
                    "{}",
                    case.name
                );
                u.anomalies.clone()
            }
            Parsed::Incomplete => Vec::new(),
        };
        if !anomalies.iter().any(case.check) {
            failures.push(format!(
                "{}: {:?} -> {:?}",
                case.name,
                parsed_kind(&parsed),
                anomalies
            ));
        }
        for a in &anomalies {
            let j = serde_json::to_string(a).unwrap();
            assert_eq!(&serde_json::from_str::<Anomaly>(&j).unwrap(), a);
        }
    }
    assert!(failures.is_empty(), "undetected:\n{}", failures.join("\n"));
}

fn parsed_kind(p: &Parsed) -> &'static str {
    match p {
        Parsed::Request { .. } => "request",
        Parsed::Unparseable(_) => "unparseable",
        Parsed::Incomplete => "incomplete",
    }
}

#[test]
fn clean_requests_have_no_anomalies() {
    for input in [
        &b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"[..],
        b"GET / HTTP/1.0\r\n\r\n",
        b"OPTIONS /x?y=1 HTTP/1.1\r\nHost: a\r\nAccept: */*\r\n\r\n",
        b"POST /f HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabc",
        b"PUT /f HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\n\r\n",
    ] {
        match parse_request(input, &ConnPolicy::default()) {
            Parsed::Request { request, consumed } => {
                assert!(
                    request.anomalies.is_empty(),
                    "{:?}: {:?}",
                    String::from_utf8_lossy(input),
                    request.anomalies
                );
                assert_eq!(consumed, input.len());
                assert!(request.body.complete);
            }
            other => panic!("{other:?}"),
        }
    }
}
