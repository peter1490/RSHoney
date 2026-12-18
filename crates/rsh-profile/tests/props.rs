//! Property tests: arbitrary, attacker-shaped input never panics, and serialised plans and
//! request views keep raw bytes losslessly.

mod common;

use std::sync::LazyLock;

use bytes::Bytes;
use common::*;
use indexmap::IndexMap;
use proptest::prelude::*;
use rsh_base::TestEnv;
use rsh_profile::spec::TextTemplatesSpec;
use rsh_profile::{
    Bundle, GeneratorRegistry, HttpRequestView, Outcome, PlannedMessage, TemplateSource, TextInput,
    TextTemplates,
};

static HARNESS: LazyLock<Harness> = LazyLock::new(|| Harness::new(&["illustrative-traversal"]));
static RT: LazyLock<tokio::runtime::Runtime> = LazyLock::new(|| {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime")
});

fn interesting_target() -> impl Strategy<Value = Vec<u8>> {
    let known = prop::sample::select(vec![
        "/",
        "/login.html",
        "/api/login",
        "/api/status",
        "/api/users/",
        "/api/search?q=",
        "/api/download?file=",
        "/static/",
        "/cgi-bin/status",
        "/a/../",
        "http://h/",
        "/api/download?file=..%2f..%2fdata/config/users.db",
        "%",
        "?",
        "//",
        "\\",
    ]);
    (known, prop::collection::vec(any::<u8>(), 0..40)).prop_map(|(k, tail)| {
        let mut v = k.as_bytes().to_vec();
        v.extend(tail);
        v
    })
}

fn request() -> impl Strategy<Value = HttpRequestView> {
    let method = prop_oneof![
        prop::sample::select(vec!["GET", "POST", "HEAD", "TRACE", "TRACK", "get", ""])
            .prop_map(|m| m.as_bytes().to_vec()),
        prop::collection::vec(any::<u8>(), 0..12),
    ];
    let target = prop_oneof![
        interesting_target(),
        prop::collection::vec(any::<u8>(), 0..80)
    ];
    let header_name = prop_oneof![
        prop::sample::select(vec![
            "Host",
            "Authorization",
            "Cookie",
            "Content-Type",
            "User-Agent",
            "user-agent"
        ])
        .prop_map(|s| s.as_bytes().to_vec()),
        prop::collection::vec(any::<u8>(), 0..16),
    ];
    let header_value = prop_oneof![
        prop::sample::select(vec![
            "Basic dXNlcjpjb3JyZWN0LWhvcnNl",
            "basic %%%",
            "a=b; c=d; ASP.NET_SessionId=x",
            "application/x-www-form-urlencoded",
        ])
        .prop_map(|s| s.as_bytes().to_vec()),
        prop::collection::vec(any::<u8>(), 0..64),
    ];
    let headers = prop::collection::vec((header_name, header_value), 0..8);
    let body = prop_oneof![
        prop::sample::select(vec![
            "username=CORP%5Calice&password=correct-horse",
            "username=svc-backup&password=x",
            "username=%ZZ&&==&password",
            "{\"username\": \"a\", \"password\": 1}",
        ])
        .prop_map(|s| s.as_bytes().to_vec()),
        prop::collection::vec(any::<u8>(), 0..200),
    ];
    let anomalies = prop::collection::vec(prop_oneof![Just("bare-lf".to_owned()), ".{0,12}"], 0..3);
    (method, target, headers, body, anomalies).prop_map(|(m, t, h, b, a)| {
        let mut r = HttpRequestView::new(Bytes::from(m), Bytes::from(t)).with_body(Bytes::from(b));
        for (n, v) in h {
            r = r.with_header(Bytes::from(n), Bytes::from(v));
        }
        for x in a {
            r = r.with_anomaly(x);
        }
        r
    })
}

fn check_plan(o: &Outcome) {
    let Some(plan) = o.plan() else { return };
    let wire = plan.wire_bytes();
    if let Some(PlannedMessage::Http(m)) = &plan.message {
        assert!(wire.starts_with(&m.status_line));
        if let Some(cl) = m.header(b"Content-Length") {
            assert_eq!(cl, m.body.len().to_string().as_bytes());
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_requests_never_panic(req in request()) {
        let h = &*HARNESS;
        let outcome = RT.block_on(h.send(&req));
        check_plan(&outcome);
        // Telemetry form: JSON round trip is lossless, whatever the bytes.
        let json = serde_json::to_string(&outcome).expect("serialises");
        let back: Outcome = serde_json::from_str(&json).expect("deserialises");
        prop_assert_eq!(back, outcome);
    }

    #[test]
    fn request_views_round_trip(req in request()) {
        let json = serde_json::to_string(&req).expect("serialises");
        let back: HttpRequestView = serde_json::from_str(&json).expect("deserialises");
        prop_assert_eq!(back, req);
    }

    #[test]
    fn arbitrary_templates_never_panic(
        tpl in prop_oneof![
            ".{0,80}",
            prop::collection::vec(prop::sample::select(vec![
                "${", "}", "$$", "$", "in.x", "fact.a.b", "|", "html", "url", "json", "upper",
                "truncate:3", "truncate:", "hex", "base64", "x", " ", "req.path", "v", ":",
            ]), 0..12).prop_map(|v| v.concat()),
        ],
        input in prop::collection::vec(any::<u8>(), 0..64),
    ) {
        let mut variables = IndexMap::new();
        variables.insert(
            "v".to_owned(),
            rsh_profile::spec::from_yaml("v.yaml", b"{ random: { hex: { bytes: 4 } } }")
                .expect("variable"),
        );
        let mut templates = IndexMap::new();
        templates.insert("t".to_owned(), TemplateSource::Text(tpl));
        let spec = TextTemplatesSpec { encoders: IndexMap::new(), variables, templates };
        if let Ok(t) = TextTemplates::from_spec("p.yaml", &spec, &GeneratorRegistry::new()) {
            let env = TestEnv::default();
            let facts = serde_json::json!({ "a": { "b": "fact" } });
            let inputs: &[(&str, &[u8])] = &[("x", &input)];
            let ti = TextInput { inputs, ..TextInput::new(&env, &facts) };
            let _ = RT.block_on(t.render("t", &ti));
        }
    }

    #[test]
    fn arbitrary_yaml_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..400)) {
        let _ = TextTemplates::from_yaml("x.yaml", &bytes, &GeneratorRegistry::new());
        let files = edited_files(&[("profile.yaml", None)]);
        let mut files = files;
        files.insert("profile.yaml".into(), Bytes::from(bytes));
        let _ = Bundle::from_files(files, &no_manifest());
    }

    #[test]
    fn mutated_route_files_never_panic(
        file in prop::sample::select(vec![
            "routes/framework.yaml", "routes/webserver.yaml", "flows/login.yaml",
            "vuln-packs/illustrative-traversal/pack.yaml",
        ]),
        edits in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..6),
    ) {
        let mut files = edited_files(&[]);
        let mut v = files[file].to_vec();
        for (i, b) in edits {
            let at = i.index(v.len());
            v[at] = b;
        }
        files.insert(file.to_owned(), Bytes::from(v));
        if let Ok(b) = Bundle::from_files(files, &no_manifest()) {
            // A mutation that still compiles must still serve without panicking.
            let h = Harness::build(std::sync::Arc::new(b), &[], 1);
            let _ = RT.block_on(h.send(&get("/api/status")));
        }
    }
}
