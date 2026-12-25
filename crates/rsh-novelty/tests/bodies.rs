//! Bodies the extractors must see into: `br` and `zstd` codings and `multipart/*`.
//!
//! The compressed fixtures were made with the reference `brotli` (1.1.0) and `zstd` (1.5.7)
//! tools by `tests/fixtures/bodies/make_bodies.sh`. All text is synthetic.

mod common;

use std::time::{Duration, Instant};

use common::*;
use proptest::prelude::*;
use rsh_novelty::body::BodyCoding;
use rsh_novelty::descriptor::CompiledMarkers;
use rsh_novelty::features::{FieldScan, Prepared, Role, prepare};
use rsh_novelty::http::{HttpLimits, HttpView, parse_http};
use rsh_novelty::span::Field;

const FORM: &str = "note=illustrative&file=../../../../etc/passwd";

fn request(content_type: &str, extra: &str, body: &[u8]) -> Vec<u8> {
    let mut raw = format!(
        "POST /in HTTP/1.1\r\nHost: d\r\nContent-Type: {content_type}\r\n{extra}Content-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    raw.extend_from_slice(body);
    raw
}

fn compiled() -> CompiledMarkers {
    markers().compile().unwrap()
}

fn with_prepared<T>(raw: &[u8], f: impl FnOnce(&HttpView, Prepared<'_>) -> T) -> T {
    let markers = compiled();
    let view = parse_http(raw, &HttpLimits::default());
    f(&view, prepare(raw, Some(&view), "http", &markers))
}

fn value<'a>(p: &'a Prepared<'_>, field: &Field) -> Vec<&'a FieldScan> {
    p.fields.iter().filter(|f| &f.field == field).collect()
}

fn text(f: &FieldScan) -> String {
    String::from_utf8_lossy(&f.first().bytes).into_owned()
}

fn param(name: &str) -> Field {
    Field::BodyParam(name.to_owned())
}

/// The names of the features that fired on `raw`.
fn fired(raw: &[u8]) -> Vec<String> {
    let ctx = Ctx::new("example-app", "198.51.100.7").pre_auth();
    let (analysis, _) = engine().assess(&http("o", 1, raw, &ctx));
    analysis
        .features
        .iter()
        .filter(|f| f.value > 0.0)
        .map(|f| f.kind.name().to_owned())
        .collect()
}

#[test]
fn brotli_and_zstd_bodies_are_decoded() {
    let plain = request("application/x-www-form-urlencoded", "", FORM.as_bytes());
    let expected = fired(&plain);
    assert!(expected.iter().any(|f| f == "traversal"), "{expected:?}");
    for (coding, kind, body) in [
        (
            "br",
            BodyCoding::Brotli,
            &include_bytes!("fixtures/bodies/illustrative-form.br")[..],
        ),
        (
            "zstd",
            BodyCoding::Zstd,
            include_bytes!("fixtures/bodies/illustrative-form.zst"),
        ),
        (
            "zstd",
            BodyCoding::Zstd,
            include_bytes!("fixtures/bodies/illustrative-frames.zst"),
        ),
    ] {
        let raw = request(
            "application/x-www-form-urlencoded",
            &format!("Content-Encoding: {coding}\r\n"),
            body,
        );
        with_prepared(&raw, |view, p| {
            assert_eq!(p.body_codings, [kind], "{coding}");
            assert!(!p.truncated);
            let file = value(&p, &param("file"));
            assert_eq!(text(file[0]), "../../../../etc/passwd");
            // Evidence points into the compressed body.
            assert!(file[0].span.start >= view.body.start && file[0].span.end <= raw.len());
        });
        assert!(fired(&raw).iter().any(|f| f == "traversal"), "{coding}");
    }
}

#[test]
fn compression_bombs_wide_windows_and_damage_are_bounded() {
    let cap = markers().body.max_output;
    let start = Instant::now();
    for (coding, body) in [
        (
            "br",
            &include_bytes!("fixtures/bodies/illustrative-zeros.br")[..],
        ),
        (
            "zstd",
            include_bytes!("fixtures/bodies/illustrative-zeros.zst"),
        ),
    ] {
        let raw = request(
            "text/plain",
            &format!("Content-Encoding: {coding}\r\n"),
            body,
        );
        let view = parse_http(&raw, &HttpLimits::default());
        let got = rsh_novelty::body::decode_body(&raw, &view, &markers().body, &markers().headers)
            .unwrap();
        assert_eq!(got.view.len(), cap, "{coding}");
        assert!(got.truncated);
    }
    assert!(start.elapsed() < Duration::from_secs(20));

    // A window of 16 MiB is refused before anything is allocated for it.
    let wide = include_bytes!("fixtures/bodies/illustrative-window24.zst");
    let raw = request("text/plain", "Content-Encoding: zstd\r\n", wide);
    with_prepared(&raw, |_, p| assert!(p.body_codings.is_empty()));

    // Cut off or not compressed at all: scanned as it is, without failing.
    for (coding, body) in [
        (
            "br",
            &include_bytes!("fixtures/bodies/illustrative-form.br")[..7],
        ),
        (
            "zstd",
            &include_bytes!("fixtures/bodies/illustrative-form.zst")[..9],
        ),
        ("br", b"\xff\xff\xff\xff plain".as_slice()),
        ("zstd", b"plain".as_slice()),
    ] {
        let raw = request(
            "text/plain",
            &format!("Content-Encoding: {coding}\r\n"),
            body,
        );
        with_prepared(&raw, |_, p| assert!(!value(&p, &Field::Body).is_empty()));
    }
}

fn form_data(parts: &[(&str, &str)]) -> Vec<u8> {
    let mut body = String::from("--XY\r\n");
    for (i, (headers, content)) in parts.iter().enumerate() {
        if i > 0 {
            body.push_str("--XY\r\n");
        }
        body.push_str(&format!("{headers}\r\n\r\n{content}\r\n"));
    }
    body.push_str("--XY--\r\n");
    request("multipart/form-data; boundary=XY", "", body.as_bytes())
}

#[test]
fn multipart_parts_are_scanned_one_by_one() {
    let raw = form_data(&[
        ("Content-Disposition: form-data; name=\"q\"", "../etc/hosts"),
        (
            "Content-Disposition: form-data; name=\"up\"; filename=\"a;b.txt\"\r\nContent-Type: text/plain",
            "see ../readme",
        ),
    ]);
    with_prepared(&raw, |_, p| {
        let q = value(&p, &param("q"));
        assert_eq!(
            (q[0].role, text(q[0]).as_str()),
            (Role::BodyParam, "../etc/hosts")
        );
        // The evidence span is exactly the value in the raw request.
        assert_eq!(q[0].span.slice(&raw), b"../etc/hosts");
        let up = value(&p, &param("up"));
        assert_eq!(
            (up[0].role, text(up[0]).as_str()),
            (Role::Body, "see ../readme")
        );
        assert_eq!(text(value(&p, &param("up.filename"))[0]), "a;b.txt");
        assert_eq!(
            text(value(&p, &Field::HeaderValue("part:content-type".to_owned()))[0]),
            "text/plain"
        );
        assert_eq!(value(&p, &Field::BodyKey("q".to_owned())).len(), 1);
        assert!(value(&p, &Field::Body).is_empty());
    });
    let traversal = |raw: &[u8]| fired(raw).iter().any(|f| f == "traversal");
    // One step is enough in a form value or a file name, not in the content of a file.
    assert!(traversal(&raw));
    let file = "Content-Disposition: form-data; name=\"up\"; filename=\"a.c\"";
    assert!(!traversal(&form_data(&[(file, "#include \"../a.h\"")])));
    let named = "Content-Disposition: form-data; name=\"up\"; filename=\"../../a.jsp\"";
    assert!(traversal(&form_data(&[(named, "x")])));
}

#[test]
fn part_transfer_encodings_are_undone() {
    let raw = form_data(&[
        (
            "Content-Disposition: form-data; name=\"b\"\r\nContent-Transfer-Encoding: BASE64",
            "Li4vLi4vLi4vZXRjL3Bhc3N3\r\nZA==",
        ),
        (
            "Content-Disposition: form-data; name=\"p\"\r\nContent-Transfer-Encoding: quoted-printable",
            "=2E=2E=2Fsec=\r\nret =zz",
        ),
        (
            "Content-Disposition: form-data; name=\"n\"\r\nContent-Transfer-Encoding: base64",
            "not base64!",
        ),
    ]);
    with_prepared(&raw, |_, p| {
        let got = |n: &str| text(value(&p, &param(n))[0]);
        assert_eq!(got("b"), "../../../etc/passwd");
        assert_eq!(got("p"), "../secret =zz");
        assert_eq!(got("n"), "not base64!");
    });
}

#[test]
fn what_is_outside_the_parts_or_cannot_be_split_is_still_scanned() {
    let body = b"preamble text\r\n--XY\r\nContent-Disposition: form-data; name=a\r\n\r\n1\r\n--XY--\r\nepilogue";
    let raw = request("multipart/mixed; boundary=\"XY\"", "", body);
    with_prepared(&raw, |_, p| {
        let outside: Vec<String> = value(&p, &Field::Body).iter().map(|f| text(f)).collect();
        assert_eq!(outside, ["preamble text\r\n", "epilogue"]);
        assert_eq!(text(value(&p, &param("a"))[0]), "1");
    });
    for content_type in ["multipart/form-data", "multipart/form-data; boundary=ZZ"] {
        let raw = request(content_type, "", body);
        with_prepared(&raw, |_, p| {
            assert_eq!(value(&p, &Field::Body).len(), 1, "{content_type}");
        });
    }
    // Parts beyond the limit are scanned together, not dropped.
    let many: Vec<(&str, &str)> =
        std::iter::repeat_n(("Content-Disposition: form-data; name=x", "y"), 70)
            .chain([("Content-Disposition: form-data; name=last", "LAST-PART")])
            .collect();
    with_prepared(&form_data(&many), |_, p| {
        assert!(p.fields.iter().any(|f| text(f).contains("LAST-PART")));
    });
}

/// A `multipart/mixed` entity with the boundary `name`, one part per element (headers, content).
fn entity(name: &str, parts: &[(&str, &[u8])]) -> Vec<u8> {
    let mut body = Vec::new();
    for (headers, content) in parts {
        body.extend_from_slice(format!("--{name}\r\n{headers}\r\n\r\n").as_bytes());
        body.extend_from_slice(content);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{name}--\r\n").as_bytes());
    body
}

/// The headers of a form part named `name` that holds a `multipart/mixed` entity.
fn wraps(name: &str, boundary: &str) -> String {
    format!(
        "Content-Disposition: form-data; name=\"{name}\"\r\nContent-Type: multipart/mixed; boundary={boundary}"
    )
}

#[test]
fn nested_multipart_is_opened_part_by_part() {
    let inner = entity(
        "IN",
        &[(
            "Content-Disposition: form-data; name=\"path\"",
            b"../etc/hosts",
        )],
    );
    let outer = entity("XY", &[(&wraps("files", "IN"), &inner)]);
    let raw = request("multipart/form-data; boundary=XY", "", &outer);
    with_prepared(&raw, |_, p| {
        let got = value(&p, &param("files.path"));
        assert_eq!(text(got[0]), "../etc/hosts");
        assert_eq!(got[0].role, Role::BodyParam);
        assert_eq!(got[0].span.slice(&raw), b"../etc/hosts");
        assert_eq!(value(&p, &Field::BodyKey("files.path".to_owned())).len(), 1);
        // The entity is not scanned a second time as one value.
        assert!(value(&p, &param("files")).is_empty());
        assert!(!p.truncated);
    });
    assert!(fired(&raw).iter().any(|f| f == "traversal"));
}

#[test]
fn multipart_deeper_than_the_limit_is_scanned_as_one_value() {
    let mut body = entity(
        "B9",
        &[("Content-Disposition: form-data; name=\"leaf\"", b"LEAF")],
    );
    for level in (1..=8).rev() {
        let inner = format!("B{}", level + 1);
        body = entity(
            &format!("B{level}"),
            &[(&wraps(&format!("l{level}"), &inner), &body)],
        );
    }
    let raw = request("multipart/form-data; boundary=B1", "", &body);
    let limit = compiled().desc.body.max_multipart_depth;
    with_prepared(&raw, |_, p| {
        let deepest = (1..=limit)
            .map(|l| format!("l{l}"))
            .collect::<Vec<_>>()
            .join(".");
        let whole = value(&p, &param(&deepest));
        assert_eq!(
            whole.len(),
            1,
            "{:?}",
            p.fields.iter().map(|f| &f.field).collect::<Vec<_>>()
        );
        assert!(text(whole[0]).contains("LEAF"));
        assert!(p.truncated, "what was not opened is reported");
    });
}

#[test]
fn a_parts_own_content_coding_is_undone() {
    let br = include_bytes!("fixtures/bodies/illustrative-form.br");
    let zlib = miniz_oxide::deflate::compress_to_vec_zlib(
        &entity(
            "IN",
            &[(
                "Content-Disposition: form-data; name=\"cmd\"",
                b"../../bin/sh",
            )],
        ),
        6,
    );
    let body = entity(
        "XY",
        &[
            (
                "Content-Disposition: form-data; name=\"a\"\r\nContent-Encoding: br",
                br,
            ),
            (
                &format!("{}\r\nContent-Encoding: deflate", wraps("z", "IN")),
                &zlib,
            ),
        ],
    );
    let raw = request("multipart/form-data; boundary=XY", "", &body);
    with_prepared(&raw, |_, p| {
        assert_eq!(text(value(&p, &param("a"))[0]), FORM);
        assert_eq!(text(value(&p, &param("z.cmd"))[0]), "../../bin/sh");
        assert_eq!(p.body_codings, [BodyCoding::Brotli, BodyCoding::Deflate]);
        for f in &p.fields {
            assert!(f.span.end <= raw.len());
        }
    });
}

#[test]
fn a_bomb_in_a_part_is_bounded_and_so_is_a_run_of_them() {
    let zeros = vec![b'a'; 8 * 1024 * 1024];
    let bomb = miniz_oxide::deflate::compress_to_vec_zlib(&zeros, 9);
    let headers = "Content-Disposition: form-data; name=\"b\"\r\nContent-Encoding: deflate";
    let parts: Vec<(&str, &[u8])> = std::iter::repeat_n((headers, &bomb[..]), 40).collect();
    let raw = request(
        "multipart/form-data; boundary=XY",
        "",
        &entity("XY", &parts),
    );
    let limit = compiled().desc.body.max_output;
    let started = Instant::now();
    with_prepared(&raw, |_, p| {
        assert!(p.truncated);
        let decoded: usize = p
            .fields
            .iter()
            .filter(|f| f.field == param("b"))
            .map(|f| f.first().bytes.len())
            .sum();
        // The budget is one for all parts; once spent, each part may still decode a little.
        assert!(decoded <= 2 * limit, "{decoded}");
    });
    assert!(started.elapsed() < Duration::from_secs(5));
}

fn fragments() -> impl Strategy<Value = Vec<u8>> {
    let piece = prop_oneof![
        prop::sample::select(vec![
            "--XY",
            "--",
            "\r\n",
            "\n",
            "Content-Disposition:",
            "Content-Transfer-Encoding:",
            "Content-Type: multipart/mixed; boundary=XY\r\n",
            "Content-Encoding: gzip\r\n",
            "Content-Encoding: deflate, br\r\n",
            "--XY\r\nContent-Type: multipart/mixed; boundary=XY\r\n\r\n",
            " base64",
            " quoted-printable",
            ";",
            "=",
            "\"",
            "\\",
            " name",
            " filename*",
            ":",
            "../",
            "\u{28}\u{b5}",
        ])
        .prop_map(|s| s.as_bytes().to_vec()),
        Just(vec![0x28, 0xb5, 0x2f, 0xfd]),
        prop::collection::vec(any::<u8>(), 0..12),
    ];
    prop::collection::vec(piece, 0..50).prop_map(|v| v.concat())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(400))]

    #[test]
    fn hostile_bodies_never_fail_and_spans_stay_in_range(
        body in fragments(),
        coding in prop::sample::select(vec!["identity", "br", "zstd", "gzip"]),
    ) {
        let raw = request(
            "multipart/form-data; boundary=XY",
            &format!("Content-Encoding: {coding}\r\n"),
            &body,
        );
        with_prepared(&raw, |_, p| {
            for f in &p.fields {
                assert!(f.span.start <= f.span.end && f.span.end <= raw.len());
                assert!(f.scanned.end <= raw.len());
            }
        });
    }
}

/// `Content-Encoding` lists codings in the order they were applied, so they are undone from
/// the last to the first.
#[test]
fn codings_are_undone_in_the_reverse_of_the_order_listed() {
    let br = include_bytes!("fixtures/bodies/illustrative-form.br");
    // Brotli first, then zlib.
    let body = miniz_oxide::deflate::compress_to_vec_zlib(br, 6);
    let raw = request(
        "application/x-www-form-urlencoded",
        "Content-Encoding: br, deflate\r\n",
        &body,
    );
    with_prepared(&raw, |_, p| {
        assert_eq!(p.body_codings, [BodyCoding::Deflate, BodyCoding::Brotli]);
        let files = value(&p, &param("file"));
        assert_eq!(files.len(), 1);
        assert_eq!(text(files[0]), "../../../../etc/passwd");
    });
}

/// A gzip stream of one member.
fn gzip(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
    out.extend(miniz_oxide::deflate::compress_to_vec(data, 6));
    // The CRC is not checked; the length is.
    out.extend([0; 4]);
    out.extend(u32::try_from(data.len()).unwrap().to_le_bytes());
    out
}

/// Short, complete streams of every coding, by the name that declares them.
fn short_streams() -> Vec<(&'static str, Vec<u8>)> {
    let zlib = |d: &[u8]| miniz_oxide::deflate::compress_to_vec_zlib(d, 6);
    vec![
        ("deflate", vec![0x03, 0x00]),
        ("deflate", zlib(b"ok")),
        ("deflate", zlib(b"")),
        ("gzip", gzip(b"ok")),
        ("gzip", gzip(b"")),
        ("br", vec![0x06]),
        (
            "zstd",
            vec![0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x00, 0x01, 0x00, 0x00],
        ),
    ]
}

const PAYLOAD: &[u8] = b"../../../../etc/passwd;id|sh";

fn part_with(headers: &str, content: &[u8]) -> Vec<u8> {
    let headers = format!("Content-Disposition: form-data; name=\"cmd\"{headers}");
    request(
        "multipart/form-data; boundary=XY",
        "",
        &entity("XY", &[(&headers, content)]),
    )
}

/// What the engine makes of `raw`: the score and the names of the traits that fired.
fn assessed(raw: &[u8]) -> (f64, Vec<String>) {
    let ctx = Ctx::new("example-app", "198.51.100.7").pre_auth();
    let (analysis, score) = engine().assess(&http("o", 1, raw, &ctx));
    let fired = analysis
        .features
        .iter()
        .filter(|f| f.value > 0.0)
        .map(|f| f.kind.name().to_owned())
        .collect();
    (score.total, fired)
}

fn assert_payload_seen(raw: &[u8], what: &str) {
    let (_, traits) = assessed(raw);
    for t in ["traversal", "injection"] {
        assert!(traits.iter().any(|f| f == t), "{what}: {traits:?}");
    }
}

/// A Zstandard skippable frame holding `content` (RFC 8878 section 3.1.2).
fn zstd_skippable(content: &[u8]) -> Vec<u8> {
    let mut out = vec![0x50, 0x2a, 0x4d, 0x18];
    out.extend_from_slice(&(content.len() as u32).to_le_bytes());
    out.extend_from_slice(content);
    out
}

/// A Brotli stream of one metadata block holding `content` (at most 256 bytes) and the empty
/// last block (RFC 7932 sections 9.1 and 9.2). `blocks` repeats the metadata block.
fn brotli_metadata(content: &[u8], blocks: usize) -> Vec<u8> {
    let len = content.len() - 1;
    // WBITS=16 (one zero bit), ISLAST=0, MNIBBLES=0, reserved, MSKIPBYTES=1, the length.
    let mut out = Vec::new();
    for block in 0..blocks {
        if block == 0 {
            out.extend_from_slice(&[0x2c | ((len as u8 & 1) << 7), (len >> 1) as u8]);
        } else {
            // Without the window bit the header is one bit shorter.
            out.extend_from_slice(&[0x16 | ((len as u8 & 3) << 6), (len >> 2) as u8]);
        }
        out.extend_from_slice(content);
    }
    out.push(0x03);
    out
}

/// What a decoder passes over without decoding is not accounted for either.
#[test]
fn what_a_decoder_skips_is_scanned_as_sent() {
    let real = [
        0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x02, 0x11, 0x00, 0x00, b'o', b'k',
    ];
    let skipped = zstd_skippable(PAYLOAD);
    let mut before_a_frame = skipped.clone();
    before_a_frame.extend_from_slice(&real);
    let mut after_a_frame = real.to_vec();
    after_a_frame.extend_from_slice(&skipped);
    let mut after_another = zstd_skippable(b"ok");
    after_another.extend_from_slice(&skipped);
    after_another.extend_from_slice(&real);
    let mut two_blocks = brotli_metadata(b"harmless", 1);
    two_blocks.pop();
    two_blocks.extend_from_slice(&brotli_metadata(PAYLOAD, 2)[2 + PAYLOAD.len()..]);
    for (coding, body) in [
        ("zstd", &skipped),
        ("zstd", &before_a_frame),
        ("zstd", &after_a_frame),
        ("zstd", &after_another),
        ("br", &brotli_metadata(PAYLOAD, 1)),
        ("br", &brotli_metadata(PAYLOAD, 2)),
        ("br", &two_blocks),
    ] {
        // The streams are what they say: the decoder accepts them as they are.
        let raw = request(
            "text/plain",
            &format!("Content-Encoding: {coding}\r\n"),
            body,
        );
        with_prepared(&raw, |_, p| assert!(!p.truncated, "{coding}"));
        assert_payload_seen(&raw, coding);
        assert_payload_seen(
            &part_with(&format!("\r\nContent-Encoding: {coding}"), body),
            coding,
        );
    }
}

#[test]
fn what_follows_a_stream_is_scanned_as_sent() {
    for (coding, stream) in short_streams() {
        let mut body = stream.clone();
        body.extend_from_slice(PAYLOAD);
        let raw = part_with(&format!("\r\nContent-Encoding: {coding}"), &body);
        assert_payload_seen(&raw, coding);
        with_prepared(&raw, |_, p| {
            assert!(
                value(&p, &param("cmd"))
                    .iter()
                    .any(|f| f.first().bytes == PAYLOAD),
                "{coding}"
            );
        });
        let raw = request(
            "text/plain",
            &format!("Content-Encoding: {coding}\r\n"),
            &body,
        );
        assert_payload_seen(&raw, coding);
    }
}

#[test]
fn what_a_broken_stream_hides_is_scanned_as_sent() {
    // One stored block, then a block type that does not exist.
    let mut broken = vec![0x00, 1, 0, 0xfe, 0xff, b'A', 0x07];
    broken.extend_from_slice(PAYLOAD);
    // A gzip member whose trailer does not give its length.
    let mut lying = gzip(b"ok");
    let n = lying.len();
    lying[n - 4] = 9;
    lying.extend_from_slice(PAYLOAD);
    for (coding, body) in [("deflate", &broken), ("gzip", &lying)] {
        assert_payload_seen(
            &part_with(&format!("\r\nContent-Encoding: {coding}"), body),
            coding,
        );
        let raw = request(
            "text/plain",
            &format!("Content-Encoding: {coding}\r\n"),
            body,
        );
        assert_payload_seen(&raw, coding);
    }
}

#[test]
fn what_follows_broken_or_finished_chunking_is_scanned() {
    for body in [
        [b"1\r\nA\r\nzz".as_slice(), PAYLOAD].concat(),
        [b"1\r\nA".as_slice(), PAYLOAD].concat(),
        [b"1\r\nA\r\n0\r\n\r\n".as_slice(), PAYLOAD].concat(),
    ] {
        let mut raw = b"POST /in HTTP/1.1\r\nHost: d\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        raw.extend_from_slice(&body);
        assert_payload_seen(&raw, "chunked");
    }
}

#[test]
fn part_headers_do_not_use_up_the_budget_before_the_content() {
    // A small scan budget: what comes before the part leaves too little for both its
    // headers and its content.
    let mut descriptor = markers();
    descriptor.limits.max_total_scan = 4096;
    let compiled = descriptor.compile().unwrap();
    let filler = "a".repeat(3000);
    let headers = format!(
        "Content-Disposition: form-data; name=\"cmd\"\r\nX-Long: {}",
        "h".repeat(2000)
    );
    let body = entity("XY", &[(&headers, PAYLOAD)]);
    let mut raw = format!(
        "POST /in?q={filler} HTTP/1.1\r\nHost: d\r\nContent-Type: multipart/form-data; boundary=XY\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    raw.extend_from_slice(&body);
    let view = parse_http(&raw, &HttpLimits::default());
    let p = prepare(&raw, Some(&view), "http", &compiled);
    assert!(p.truncated);
    assert_eq!(value(&p, &param("cmd"))[0].first().bytes, PAYLOAD);
}

#[test]
fn every_member_of_a_gzip_stream_is_decoded() {
    let body = [gzip(b"note=a&file=../"), gzip(b"../../../etc/passwd")].concat();
    let raw = request(
        "application/x-www-form-urlencoded",
        "Content-Encoding: gzip\r\n",
        &body,
    );
    with_prepared(&raw, |_, p| {
        let got: Vec<String> = value(&p, &param("file")).iter().map(|f| text(f)).collect();
        assert_eq!(got, ["../../../../etc/passwd"]);
        assert!(!p.truncated);
    });
}

#[test]
fn a_spent_budget_leaves_later_parts_readable() {
    let bomb = miniz_oxide::deflate::compress_to_vec_zlib(&vec![b'a'; 1 << 20], 9);
    let coded = miniz_oxide::deflate::compress_to_vec_zlib(PAYLOAD, 6);
    let body = entity(
        "XY",
        &[
            (
                "Content-Disposition: form-data; name=\"b\"\r\nContent-Encoding: deflate",
                &bomb,
            ),
            (
                "Content-Disposition: form-data; name=\"cmd\"\r\nContent-Encoding: deflate",
                &coded,
            ),
        ],
    );
    let raw = request("multipart/form-data; boundary=XY", "", &body);
    with_prepared(&raw, |_, p| {
        assert!(p.truncated);
        assert_eq!(value(&p, &param("cmd"))[0].first().bytes, PAYLOAD);
    });
    assert_payload_seen(&raw, "after a bomb");
}

#[test]
fn every_stage_of_a_parts_codings_is_charged() {
    // Deflate within deflate: the inner stream is 250,000 bytes of empty blocks and
    // decodes to nothing.
    let mut inner = [0u8, 0, 0, 0xff, 0xff].repeat(50_000);
    inner.extend([3, 0]);
    let outer = miniz_oxide::deflate::compress_to_vec_zlib(&inner, 9);
    let headers =
        "Content-Disposition: form-data; name=\"p\"\r\nContent-Encoding: deflate, deflate";
    let one = |n: usize| {
        let parts: Vec<(&str, &[u8])> = std::iter::repeat_n((headers, &outer[..]), n).collect();
        request(
            "multipart/form-data; boundary=XY",
            "",
            &entity("XY", &parts),
        )
    };
    with_prepared(&one(1), |_, p| assert!(!p.truncated));
    // Two such parts are more work than the budget of all parts.
    with_prepared(&one(2), |_, p| assert!(p.truncated));
    let started = Instant::now();
    with_prepared(&one(64), |_, p| assert!(p.truncated));
    assert!(started.elapsed() < Duration::from_secs(20));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// A coding that does not cover a payload hides nothing of it.
    #[test]
    fn declaring_a_coding_before_a_payload_never_lowers_the_score(
        filler in "[a-z =&+%./]{0,40}",
        which in 0..short_streams().len(),
        tail in prop::collection::vec(any::<u8>(), 0..24),
        content_type in prop::sample::select(vec![
            "text/plain",
            "application/x-www-form-urlencoded",
            "application/octet-stream",
        ]),
    ) {
        let (coding, stream) = short_streams().swap_remove(which);
        let payload = [filler.as_bytes(), PAYLOAD, &tail].concat();
        let coded = [stream, payload.clone()].concat();
        let plain = assessed(&request(content_type, "", &payload));
        let declared = assessed(&request(
            content_type,
            &format!("Content-Encoding: {coding}\r\n"),
            &coded,
        ));
        prop_assert!(declared.0 >= plain.0 - 1e-9, "body: {:?} < {:?}", declared, plain);
        let header = format!("\r\nContent-Encoding: {coding}");
        let plain = assessed(&part_with("", &payload));
        let declared = assessed(&part_with(&header, &coded));
        prop_assert!(declared.0 >= plain.0 - 1e-9, "part: {:?} < {:?}", declared, plain);
    }
}
