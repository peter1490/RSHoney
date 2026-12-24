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
        // The budget is one for all parts; what is left over stays as sent.
        assert!(decoded <= limit + bomb.len() * 40, "{decoded}");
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
