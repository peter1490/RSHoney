//! The TAXII server against the OASIS client and reference server: `tests/taxii/conformance.py`
//! drives our server and medallion 3.0.0 with taxii2-client 2.3.0 through the same operations
//! (additions, versions, filters, pages, manifests, deletion, permissions) and what it saw is
//! compared operation by operation. Every difference has to be one listed here, with its
//! reason. Needs Docker and the image `tests/taxii/build.sh` builds.

use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, Response, StatusCode, Uri, header};
use rsh_publish::Timestamp;
use rsh_publish::taxii::{
    ApiRootConfig, CollectionConfig, MemoryStore, TaxiiConfig, TaxiiHttpRequest, TaxiiWriteConfig,
    TokenAuth, TokenAuthConfig, TokenPrincipalConfig, handle_request,
};
use serde_json::{Value, json};
use uuid::Uuid;

const IMAGE: &str = "rsh-publish-taxii:1";
const OPEN: &str = "91a7b528-80eb-42ed-a74d-c6fbd5a26116";
const READ_ONLY: &str = "52892447-4d7e-4f70-b94d-d7f22742ff63";
const WRITE_ONLY: &str = "64993447-4d7e-4f70-b94d-d7f22742ee63";
const NOTHING: &str = "75994447-4d7e-4f70-b94d-d7f22742dd63";

struct Server {
    config: TaxiiConfig,
    auth: TokenAuth,
    store: Mutex<MemoryStore>,
}

fn server() -> Server {
    let collection = |id: &str| CollectionConfig {
        id: Uuid::parse_str(id).unwrap(),
        title: id[..8].to_owned(),
        description: None,
        can_read: true,
    };
    let grants = |ids: &[&str]| ids.iter().map(|id| format!("api/{id}")).collect();
    Server {
        config: TaxiiConfig {
            discovery_path: "/taxii2/".into(),
            public_base_url: None,
            title: "conformance".into(),
            description: None,
            contact: None,
            api_roots: vec![ApiRootConfig {
                name: "api".into(),
                title: "api".into(),
                description: None,
                collections: [OPEN, READ_ONLY, WRITE_ONLY, NOTHING]
                    .iter()
                    .map(|id| collection(id))
                    .collect(),
            }],
            default_root: None,
            default_page_size: 100,
            max_page_size: 100,
            max_content_length: 1 << 20,
        },
        auth: TokenAuth::new(&TokenAuthConfig {
            realm: "conformance".into(),
            principals: vec![TokenPrincipalConfig {
                name: "tester".into(),
                token_sha256: TokenAuth::token_digest("conformance-password"),
                read: grants(&[OPEN, READ_ONLY]),
                write: grants(&[OPEN, WRITE_ONLY]),
            }],
        })
        .unwrap(),
        store: Mutex::new(MemoryStore::new()),
    }
}

async fn serve(
    State(server): State<Arc<Server>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response<axum::body::Body> {
    let text = |name: header::HeaderName| headers.get(name).and_then(|v| v.to_str().ok());
    // The client resolves API roots given as paths against the discovery URL.
    let resp = handle_request(
        &server.config,
        &TaxiiWriteConfig::default(),
        &mut *server.store.lock().unwrap(),
        &server.auth,
        &TaxiiHttpRequest {
            method: method.as_str(),
            path: uri.path(),
            query: uri.query().unwrap_or(""),
            accept: text(header::ACCEPT),
            content_type: text(header::CONTENT_TYPE),
            authorization: text(header::AUTHORIZATION),
            body: &body,
        },
        Timestamp::from_system_time(SystemTime::now()),
    );
    let mut out = Response::builder().status(StatusCode::from_u16(resp.status).unwrap());
    for (name, value) in &resp.headers {
        out = out.header(name, value);
    }
    out.body(axum::body::Body::from(resp.body)).unwrap()
}

fn docker(args: &[&str]) -> Option<std::process::Output> {
    Command::new("docker").args(args).output().ok()
}

/// Runs the script in a container; `network` is `host` to reach a server of this test.
fn script(network: &str, args: &[&str]) -> Value {
    let name = format!("rsh-publish-taxii-{}-{}", std::process::id(), args[0]);
    let mount = format!(
        "{}/tests/taxii/conformance.py:/conformance.py:ro",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut all = vec![
        "run",
        "--rm",
        "--name",
        &name,
        "--network",
        network,
        "-v",
        &mount,
        IMAGE,
        "timeout",
        "120",
        "python",
        "/conformance.py",
    ];
    all.extend_from_slice(args);
    let out = docker(&all).expect("docker ran");
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

const V1: &str = "2026-01-01T00:00:00.000Z";
const V2: &str = "2026-02-01T00:00:00Z";
const V3: &str = "2026-02-01T00:00:00.500Z";

/// Where this server differs from the reference, and what it must answer instead.
fn deviations() -> Vec<(&'static str, Value, &'static str)> {
    let v1 = |n: u32| format!("{n}@{V1}");
    vec![
        (
            "add duplicate",
            json!(["complete", 1, 1, 0, 0]),
            "§5.4: publishing an exact duplicate must not be an error; medallion counts a failure",
        ),
        (
            "versions",
            json!([V1, V2, V3]),
            "§3.5: results are in the order they were added; medallion sorts the strings, \
             latest first",
        ),
        (
            "versions paged",
            json!([[V1, V2], true, [V3], false]),
            "as for versions",
        ),
        ("after delete 1 v2", json!([V1, V3]), "as for versions"),
        (
            "object version never had",
            json!({"http": 404}),
            "as for get deleted version: no version matches; medallion answers an empty 200",
        ),
        (
            "get deleted version",
            json!({"http": 404}),
            "§5.7: fetching a deleted version must answer 404; medallion answers an empty 200",
        ),
        (
            "after delete of 1",
            json!({"http": 404}),
            "§5.7: a deleted object must be gone; without match[version] medallion deletes \
             only the latest version",
        ),
        (
            "objects after delete",
            json!([v1(2), v1(4), v1(5)]),
            "as for after delete of 1",
        ),
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn the_oasis_client_sees_what_the_reference_server_would_show() {
    if !docker(&["image", "inspect", IMAGE]).is_some_and(|o| o.status.success()) {
        println!("SKIPPED: docker image {IMAGE} is not present (run tests/taxii/build.sh)");
        return;
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = axum::Router::new()
        .fallback(serve)
        .with_state(Arc::new(server()));
    let serving = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let (ours, reference) = tokio::task::spawn_blocking(move || {
        (
            script("host", &["run", &url]),
            script("none", &["reference"]),
        )
    })
    .await
    .unwrap();
    serving.abort();

    let ours = ours.as_object().unwrap();
    let reference = reference.as_object().unwrap();
    assert_eq!(
        ours.keys().collect::<Vec<_>>(),
        reference.keys().collect::<Vec<_>>()
    );
    assert_eq!(ours.len(), 59, "every operation of the script ran");
    let deviations = deviations();
    let mut wrong = Vec::new();
    for (operation, seen) in ours {
        let expected = &reference[operation];
        match deviations.iter().find(|(name, _, _)| name == operation) {
            Some((_, ours_must, why)) => {
                if seen != ours_must {
                    wrong.push(format!("{operation}: {seen}, must be {ours_must} ({why})"));
                }
                if expected == ours_must {
                    wrong.push(format!("{operation}: listed as a deviation and is not one"));
                }
            }
            None => {
                if seen != expected {
                    wrong.push(format!("{operation}: {seen}, the reference: {expected}"));
                }
            }
        }
    }
    for (name, _, _) in &deviations {
        if !ours.contains_key(*name) {
            wrong.push(format!("{name}: listed as a deviation and not observed"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
