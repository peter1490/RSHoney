//! The captured personas of `profiles/h2/` against their captures.
//!
//! Each observation holds, for about two hundred probes, the bytes the tool wrote to the
//! reference server and everything the server did. Here the same scripts are run against
//! this engine serving the compiled persona, over TLS on an in-memory pipe with tokio's
//! clock paused (the server's timeouts of a minute pass at once), and the two
//! conversations are compared after the normalisation of
//! `examples/h2observe/tool/observe.rs`. The handler answers with the reference's own
//! status, fields and body, so what is compared is what the engine and the persona decide.

#![allow(dead_code)]

#[path = "../examples/h2observe/tool/mod.rs"]
mod tool;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

use bytes::Bytes;
use rsh_http2::H2Persona;
use tool::diff::{Difference, difference};
use tool::model::{Event, Observation, unpack_hex};
use tool::replay::{Candidate, Site, acceptor, listen, over_pipe};

const PROFILES: [&str; 3] = ["nginx/1.30.9", "nginx/1.28.3", "apache-httpd/2.4.72"];

fn dir(profile: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../profiles/h2")
        .join(profile)
}

fn read(profile: &str, file: &str) -> String {
    let path = dir(profile).join(file);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn observation(profile: &str) -> Observation {
    serde_json::from_str(&read(profile, "observation.json")).expect("observation.json")
}

fn persona(profile: &str) -> H2Persona {
    let p: H2Persona = serde_yaml_ng::from_str(&read(profile, "persona.yaml")).expect("persona");
    p.validate().expect("valid persona");
    p
}

fn check_report(profile: &str) -> Vec<Difference> {
    serde_json::from_str(&read(profile, "check.json")).expect("check.json")
}

/// The probe of a `field` of a check report.
fn probe_of(field: &str) -> &str {
    field.split(':').next().unwrap_or(field)
}

/// Replays the probes of `obs` (those in `only`, or all) against `persona` and returns the
/// differences.
async fn replay(persona: H2Persona, obs: &Observation, only: &[&str]) -> Vec<Difference> {
    let candidate = Candidate {
        tls: acceptor(&obs.authority).expect("certificate"),
        persona: Arc::new(persona),
        site: Arc::new(Site::new(obs)),
        authority: obs.authority.clone(),
    };
    let mut out = Vec::new();
    for probe in &obs.probes {
        if only.is_empty() || only.contains(&probe.id.as_str()) {
            let events = over_pipe(&candidate, probe).await;
            out.extend(difference(probe, &events));
        }
    }
    out
}

/// Every probe of the capture: only those listed in the profile's `check.json` may differ.
async fn replays_the_capture(profile: &str) {
    let obs = observation(profile);
    assert!(obs.probes.len() >= 200, "{} probes", obs.probes.len());
    let found = replay(persona(profile), &obs, &[]).await;
    let reported = check_report(profile);
    let known: BTreeSet<&str> = reported.iter().map(|d| probe_of(&d.field)).collect();
    let new: Vec<&Difference> = found
        .iter()
        .filter(|d| !known.contains(probe_of(&d.field)))
        .collect();
    assert!(
        new.is_empty(),
        "{profile}: probes that differ and are not in check.json: {new:#?}"
    );
}

#[tokio::test(start_paused = true)]
async fn nginx_1_30_9_behaves_as_captured() {
    replays_the_capture("nginx/1.30.9").await;
}

#[tokio::test(start_paused = true)]
async fn nginx_1_28_3_behaves_as_captured() {
    replays_the_capture("nginx/1.28.3").await;
}

#[tokio::test(start_paused = true)]
async fn apache_2_4_72_behaves_as_captured() {
    replays_the_capture("apache-httpd/2.4.72").await;
}

/// The comparison is not one that anything passes: a persona changed in one behaviour fails
/// the probes that show it, and another server's persona fails many.
#[tokio::test(start_paused = true)]
async fn a_wrong_persona_is_noticed() {
    let obs = observation("nginx/1.30.9");
    let probes = ["get-root", "data-large", "ping-short", "path-relative"];
    assert_eq!(replay(persona("nginx/1.30.9"), &obs, &probes).await, []);

    let mut wrong = persona("nginx/1.30.9");
    wrong.data.max_frame_size = 16_384;
    wrong.hpack.huffman = rsh_http2::hpack::HuffmanPolicy::Never;
    wrong.request_checks.path_origin_form = false;
    let found = replay(wrong, &obs, &probes).await;
    let differing: BTreeSet<&str> = found.iter().map(|d| probe_of(&d.field)).collect();
    for probe in ["get-root", "data-large", "path-relative"] {
        assert!(differing.contains(probe), "{probe} not noticed: {found:#?}");
    }
    assert!(!differing.contains("ping-short"), "{found:#?}");

    let other = replay(persona("apache-httpd/2.4.72"), &obs, &probes).await;
    assert_eq!(other.len(), probes.len(), "{other:#?}");
}

/// Timeouts of the persona are the times of the capture: each slow probe's close or frame
/// times agree within the tool's tolerance (checked by `difference`), and the probes that
/// wait are among those replayed.
#[tokio::test(start_paused = true)]
async fn timeouts_are_those_of_the_capture() {
    for profile in PROFILES {
        let obs = observation(profile);
        let slow: Vec<&str> = obs
            .probes
            .iter()
            .filter(|p| p.slow)
            .map(|p| p.id.as_str())
            .collect();
        assert!(slow.len() >= 8, "{profile}: {slow:?}");
        assert_eq!(replay(persona(profile), &obs, &slow).await, [], "{profile}");

        // A timeout a few seconds off is noticed.
        let mut wrong = persona(profile);
        wrong.timeouts.idle_ms += 5_000;
        let found = replay(wrong, &obs, &["timeout-idle-new"]).await;
        assert_eq!(found.len(), 1, "{profile}: {found:#?}");
    }
}

/// `persona.yaml` and `provenance.json` are what the compiler makes of the observation.
#[test]
fn the_profiles_are_compiled_from_their_observations() {
    for profile in PROFILES {
        let compiled =
            tool::compile::compile(profile, &observation(profile)).expect("observation compiles");
        assert_eq!(compiled.persona, persona(profile), "{profile}");
        assert_eq!(
            tool::compile::persona_yaml(&compiled.persona).expect("yaml"),
            read(profile, "persona.yaml"),
            "{profile}"
        );
        let stored: serde_json::Value =
            serde_json::from_str(&read(profile, "provenance.json")).expect("provenance.json");
        assert_eq!(
            stored,
            serde_json::json!({ "provenance": compiled.provenance }),
            "{profile}"
        );
    }
}

/// Every value of a captured persona has a provenance entry: the field itself or a group
/// that holds it.
#[test]
fn every_persona_value_has_a_provenance() {
    fn leaves(prefix: &str, value: &serde_json::Value, out: &mut Vec<String>) {
        match value {
            serde_json::Value::Object(map) if !map.is_empty() => {
                for (k, v) in map {
                    let path = if prefix.is_empty() {
                        k.clone()
                    } else {
                        format!("{prefix}.{k}")
                    };
                    leaves(&path, v, out);
                }
            }
            _ => out.push(prefix.to_string()),
        }
    }
    for profile in PROFILES {
        let persona = serde_json::to_value(persona(profile)).expect("serialise");
        let stored: serde_json::Value =
            serde_json::from_str(&read(profile, "provenance.json")).expect("provenance.json");
        let noted: BTreeSet<&str> = stored["provenance"]
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        let mut all = Vec::new();
        leaves("", &persona, &mut all);
        let missing: Vec<&String> = all
            .iter()
            .filter(|path| *path != "label")
            .filter(|path| {
                !std::iter::successors(Some(path.as_str()), |p| {
                    p.rsplit_once('.').map(|(head, _)| head)
                })
                .any(|p| noted.contains(p))
            })
            .collect();
        assert!(missing.is_empty(), "{profile}: {missing:#?}");
    }
}

/// One request of the `h2` crate, its flow-control window released as the body arrives.
async fn get(
    send: &mut h2::client::SendRequest<Bytes>,
    method: &str,
    url: &str,
) -> (u16, http::HeaderMap, Vec<u8>) {
    let request = http::Request::builder()
        .method(method)
        .uri(url)
        .body(())
        .expect("request");
    std::future::poll_fn(|cx| send.poll_ready(cx))
        .await
        .expect("ready");
    let (response, _) = send.send_request(request, true).expect("send");
    let response = response.await.expect("response");
    let (head, mut body) = response.into_parts();
    let mut out = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.expect("data");
        body.flow_control()
            .release_capacity(chunk.len())
            .expect("release");
        out.extend_from_slice(&chunk);
    }
    (head.status.as_u16(), head.headers, out)
}

/// Clients that are not the observation tool are served by the captured personas: the `h2`
/// crate and, where it is installed with HTTP/2, `curl`, each over TLS.
#[tokio::test]
async fn real_clients_are_served() {
    for profile in PROFILES {
        let obs = observation(profile);
        let candidate = Candidate {
            tls: acceptor(&obs.authority).expect("certificate"),
            persona: Arc::new(persona(profile)),
            site: Arc::new(Site::new(&obs)),
            authority: obs.authority.clone(),
        };
        let addr = listen(&candidate).await.expect("listen");

        let tls = tokio_rustls::TlsConnector::from(tool::client::client_config());
        let socket = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let name = rustls::pki_types::ServerName::try_from(obs.authority.clone()).expect("name");
        let stream = tls.connect(name, socket).await.expect("handshake");
        let (mut send, connection) = h2::client::handshake(stream).await.expect("h2");
        let driver = tokio::spawn(connection);
        let base = format!("https://{}", obs.authority);
        let (status, headers, body) = get(&mut send, "GET", &format!("{base}/")).await;
        assert_eq!(status, 200, "{profile}");
        assert_eq!(body.len(), 1380, "{profile}");
        assert!(headers.contains_key("server"), "{profile}: {headers:?}");
        // Larger than the initial windows of both sides.
        let large = format!("{base}/h2-200k.bin");
        let (status, _, body) = get(&mut send, "GET", &large).await;
        assert_eq!((status, body.len()), (200, 200_000), "{profile}");
        assert!(body == tool::probes::site_file(200_000), "{profile}");
        let (status, _, body) = get(&mut send, "HEAD", &format!("{base}/")).await;
        assert_eq!((status, body.len()), (200, 0), "{profile}");
        drop(send);
        driver.abort();

        let Ok(out) = tokio::process::Command::new("curl")
            .arg("--version")
            .output()
            .await
        else {
            eprintln!("SKIPPED: the curl part of real_clients_are_served (no curl)");
            continue;
        };
        if !String::from_utf8_lossy(&out.stdout).contains("HTTP2") {
            eprintln!("SKIPPED: the curl part of real_clients_are_served (curl without HTTP/2)");
            continue;
        }
        let url = format!("https://{}:{}/h2-200k.bin", obs.authority, addr.port());
        let resolve = format!("{}:{}:127.0.0.1", obs.authority, addr.port());
        let out = tokio::process::Command::new("curl")
            .args([
                "-q",
                "-sS",
                "-k",
                "--http2",
                "--noproxy",
                "*",
                "--max-time",
                "20",
            ])
            .args(["--resolve", &resolve, "-o", "/dev/null"])
            .args(["-w", "%{http_version} %{response_code} %{size_download}"])
            .arg(&url)
            .output()
            .await
            .expect("curl runs");
        assert!(out.status.success(), "{profile}: {out:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "2 200 200000",
            "{profile}"
        );
    }
}

/// The abbreviation of the scripts is reversible, and its parser does not panic.
#[test]
fn script_hex_runs() {
    let data = [vec![0u8; 3], vec![b'a'; 100_000], vec![1, 2, 3]].concat();
    let packed = tool::model::pack_hex(&data);
    assert_eq!(packed, "000000(61*100000)010203");
    assert_eq!(unpack_hex(&packed).expect("unpack"), data);
    for bad in [
        "(",
        "(61)",
        "(61*",
        "(6161*2)",
        "(61*99999999999)",
        "zz",
        ")",
    ] {
        assert!(unpack_hex(bad).is_err(), "{bad}");
    }
}

/// The probes whose refusals are the engine's to make, not a handler's.
const ENGINE_REFUSES: [&str; 34] = [
    "single-value-fields",
    "single-value-expect",
    "connect",
    "connect-port",
    "connect-port-ipv6",
    "connect-userinfo",
    "connect-scheme-path",
    "connect-scheme",
    "connect-path",
    "scheme-uppercase",
    "scheme-malformed",
    "authority-userinfo",
    "host-empty",
    "host-empty-only",
    "value-control-bytes",
    "uppercase-empty-then-literal",
    "name-space-empty-then-literal",
    "pseudo-unknown-empty-then-literal",
    "host-empty-then-literal",
    "host-indexed-then-literal",
    "connect-path-percent",
    "connect-path-percent-letters",
    "connect-path-percent-valid",
    "connect-path-percent-zero",
    "connect-path-space",
    "connect-path-above-root",
    "connect-path-below-root",
    "connect-path-escaped-dots",
    "connect-path-query-percent",
    "fault-method-then-empty-authority",
    "fault-path-then-empty-authority",
    "fault-scheme-then-empty-authority",
    "fault-authority-then-empty-path",
    "empty-method-then-ping",
];

/// Per stream, a status 400 or 405 or a reset.
fn refusals(events: &[Event]) -> BTreeMap<u32, String> {
    events
        .iter()
        .filter_map(|e| {
            let Event::Frame(f) = e else { return None };
            if f.kind == "RST_STREAM" {
                let code = f.code.clone().filter(|c| c != "NO_ERROR")?;
                return Some((f.stream, code));
            }
            let status = f.fields.iter().flatten().find(|x| x.name == ":status")?;
            matches!(status.value.as_str(), "400" | "405").then(|| (f.stream, status.value.clone()))
        })
        .collect()
}

/// A candidate whose handler serves everything, so that every refusal in a run is the
/// engine's. The probes to run it with are those of the observation returned: the handler
/// answers a stream with the status they hold.
fn serving_everything(persona: H2Persona, obs: &Observation) -> (Candidate, Observation) {
    let mut served = obs.clone();
    for p in &mut served.probes {
        for events in std::iter::once(&mut p.events).chain(p.variants.iter_mut()) {
            for e in events {
                let Event::Frame(f) = e else { continue };
                for x in f.fields.iter_mut().flatten() {
                    if x.name == ":status" {
                        x.value = "200".to_string();
                    }
                }
            }
        }
    }
    let candidate = Candidate {
        tls: acceptor(&obs.authority).expect("certificate"),
        persona: Arc::new(persona),
        site: Arc::new(Site::new(&served)),
        authority: obs.authority.clone(),
    };
    (candidate, served)
}

/// The replays above answer with the reference's own status, so a refusal the engine did
/// not make would pass them. Here the handler serves everything.
#[tokio::test(start_paused = true)]
async fn what_the_reference_refuses_the_engine_refuses_itself() {
    let probe = |obs: &Observation, id: &str| {
        let found = obs.probes.iter().find(|p| p.id == id);
        found.unwrap_or_else(|| panic!("no probe {id}")).clone()
    };
    for profile in PROFILES {
        let obs = observation(profile);
        let (candidate, served) = serving_everything(persona(profile), &obs);
        let mut refused = 0;
        for id in ENGINE_REFUSES {
            let want = refusals(&probe(&obs, id).events);
            let got = refusals(&over_pipe(&candidate, &probe(&served, id)).await);
            assert_eq!(got, want, "{profile} {id}");
            refused += want.len();
        }
        assert!(refused >= 20, "{profile}: {refused} refusals compared");
    }

    // A persona that takes every field more than once is noticed here.
    let obs = observation("nginx/1.30.9");
    let mut lenient = persona("nginx/1.30.9");
    lenient.single_value_fields.clear();
    let (candidate, served) = serving_everything(lenient, &obs);
    let id = "single-value-fields";
    let got = refusals(&over_pipe(&candidate, &probe(&served, id)).await);
    assert_ne!(got, refusals(&probe(&obs, id).events));
}
