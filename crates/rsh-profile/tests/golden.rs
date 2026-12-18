//! Golden byte tests: each case runs one request against a fresh decoy (fixed clock and seed)
//! and compares the exact wire bytes and the serialised outcome with `tests/golden/<case>.*`.
//!
//! After an intended change, regenerate with `RSH_PROFILE_BLESS=1 cargo test --test golden`
//! and review the diff.

mod common;

use std::path::PathBuf;

use bytes::Bytes;
use common::{Harness, form_post, get};
use rsh_profile::{HttpRequestView, Outcome};

const PACK: &str = "illustrative-traversal";

fn golden_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden")
}

fn check(name: &str, ext: &str, actual: &[u8]) {
    let path = golden_dir().join(format!("{name}.{ext}"));
    if std::env::var_os("RSH_PROFILE_BLESS").is_some() {
        std::fs::create_dir_all(golden_dir()).expect("golden dir");
        std::fs::write(&path, actual).expect("write golden");
        return;
    }
    let expected = std::fs::read(&path)
        .unwrap_or_else(|_| panic!("missing {}; run with RSH_PROFILE_BLESS=1", path.display()));
    if expected != actual {
        panic!(
            "{name}.{ext} differs from golden\n--- expected\n{}\n--- actual\n{}",
            String::from_utf8_lossy(&expected).escape_debug(),
            String::from_utf8_lossy(actual).escape_debug()
        );
    }
}

async fn case(name: &str, req: HttpRequestView) {
    let h = Harness::new(&[PACK]);
    let outcome = h.send(&req).await;
    let wire = match &outcome {
        Outcome::Answer(p) => p.wire_bytes(),
        Outcome::Miss(m) => m
            .degraded
            .as_ref()
            .map(|d| d.wire_bytes())
            .unwrap_or_default(),
    };
    check(name, "http", &wire);
    let json = serde_json::to_vec_pretty(&outcome).expect("outcome serialises");
    check(name, "json", &json);
    // The serialised outcome reads back to the same value.
    let back: Outcome = serde_json::from_slice(&json).expect("outcome deserialises");
    assert_eq!(back, outcome, "{name}: JSON round trip");
}

fn raw(method: &'static str, target: &'static str) -> HttpRequestView {
    HttpRequestView::new(method, target)
}

#[tokio::test]
async fn golden_root_redirect() {
    case("root-redirect", get("/")).await;
}

#[tokio::test]
async fn golden_login_page_splices() {
    case("login-page", get("/login.html")).await;
}

#[tokio::test]
async fn golden_login_page_head() {
    case("login-page-head", raw("HEAD", "/login.html")).await;
}

#[tokio::test]
async fn golden_help_interpolated_blob() {
    case("help-page", get("/help.html")).await;
}

#[tokio::test]
async fn golden_binary_blob() {
    case("favicon", get("/favicon.ico")).await;
}

#[tokio::test]
async fn golden_parametric_in_segment() {
    case("static-script", get("/static/app%2Dmain.js")).await;
}

#[tokio::test]
async fn golden_lf_close_delimited() {
    case(
        "legacy-cgi",
        get("/cgi-bin/status").with_header("User-Agent", "<script>alert(1)</script>"),
    )
    .await;
}

#[tokio::test]
async fn golden_chunked_with_trailer() {
    case("api-status", get("/api/status")).await;
}

#[tokio::test]
async fn golden_reflection_encoders() {
    case("api-search", get("/api/search?q=a%20b<\"x\">&y=1")).await;
}

#[tokio::test]
async fn golden_kernel_raw() {
    case("kernel-bad-request", get("/").with_anomaly("bare-lf")).await;
}

#[tokio::test]
async fn golden_silent_reset() {
    case("kernel-drop-track", raw("TRACK", "/")).await;
}

#[tokio::test]
async fn golden_miss_degraded() {
    case("miss-api", get("/api/nope")).await;
}

#[tokio::test]
async fn golden_vuln_trigger_seeded() {
    case(
        "traversal-trigger",
        get("/api/download?file=..%2f..%2fdata/config/users.db"),
    )
    .await;
}

#[tokio::test]
async fn golden_login_failure_with_credential() {
    case(
        "login-fail",
        form_post("/api/login", "username=CORP%5Calice&password=hunter2"),
    )
    .await;
}

#[tokio::test]
async fn golden_handler() {
    case(
        "handler",
        HttpRequestView::new("POST", "/api/diagnostics").with_body(Bytes::from_static(b"x")),
    )
    .await;
}
