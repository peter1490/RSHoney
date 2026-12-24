//! `rsh` against the real `rsh-api` router: the in-memory backends (`StoreBackend::memory`,
//! the same code paths as a deployment except the stores) served on 127.0.0.1:0, with a test
//! identity provider answered in process (nothing leaves the machine). Keys are minted by the
//! API's development-key function; people are signed tokens of the test provider.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use rsh_api::auth::fetch::{FetchError, HttpFetcher};
use rsh_api::auth::oidc::{OidcConfig, OidcVerifier};
use rsh_api::backend::StoreBackend;
use rsh_api::dev::{DevKey, mint_dev_key};
use rsh_api::{ApiBuilder, ApiConfig};
use rsh_base::{BoxFuture, Env, SystemEnv};
use serde_json::{Value, json};

use crate::harness::{Outcome, Rsh, rsh};

const ISSUER: &str = "https://idp.invalid";
const AUDIENCE: &str = "rsh-api";

/// The documents of the test identity provider, answered without any connection.
struct Documents {
    jwks: Value,
}

impl HttpFetcher for Documents {
    fn get<'a>(
        &'a self,
        url: &'a str,
        _max_bytes: usize,
    ) -> BoxFuture<'a, Result<Bytes, FetchError>> {
        Box::pin(async move {
            let doc = if url == format!("{ISSUER}/.well-known/openid-configuration") {
                json!({"issuer": ISSUER, "jwks_uri": format!("{ISSUER}/keys")})
            } else if url == format!("{ISSUER}/keys") {
                self.jwks.clone()
            } else {
                return Err(FetchError::Status(404));
            };
            Ok(Bytes::from(serde_json::to_vec(&doc).unwrap_or_default()))
        })
    }
}

/// A running API.
pub struct Api {
    pub url: String,
    signer: Ed25519KeyPair,
    keys: Vec<(String, String)>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Api {
    fn drop(&mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Api {
    /// Starts the API with one development key per `(name, roles)` of `keys`.
    pub fn start(keys: &[(&str, &[&str])]) -> Api {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("key");
        let signer = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("key");
        let jwks = json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "k1", "use": "sig",
            "x": URL_SAFE_NO_PAD.encode(signer.public_key().as_ref())}]});
        let wanted: Vec<(String, Vec<String>)> = keys
            .iter()
            .map(|(n, r)| ((*n).to_owned(), r.iter().map(|x| (*x).to_owned()).collect()))
            .collect();
        let (tx, rx) = mpsc::channel::<(SocketAddr, Vec<(String, String)>)>();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("runtime");
            rt.block_on(async move {
                let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
                let config = ApiConfig::default();
                let backend = Arc::new(StoreBackend::memory(env.clone()));
                let verifier = OidcVerifier::new(
                    OidcConfig::new(ISSUER, AUDIENCE),
                    Arc::new(Documents { jwks }),
                    env.clone(),
                );
                let builder = ApiBuilder::new(env, config.clone()).with_oidc(Arc::new(verifier));
                let builder = backend.install_engines(backend.install(builder));
                let app = builder.build().expect("API assembly");
                let dir = tempfile::tempdir().expect("key directory");
                let mut minted = Vec::new();
                for (name, roles) in wanted {
                    let path = dir.path().join(format!("{name}.key"));
                    mint_dev_key(
                        &app,
                        true,
                        &DevKey {
                            path: path.clone(),
                            roles,
                            lifetime: Duration::from_secs(3600),
                        },
                    )
                    .await
                    .expect("development key");
                    let token = std::fs::read_to_string(&path).expect("token");
                    minted.push((name, token.trim().to_owned()));
                }
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                    .await
                    .expect("bind");
                let addr = listener.local_addr().expect("address");
                tx.send((addr, minted)).expect("report the address");
                let router = app.router();
                let _ = rsh_api::server::serve(listener, router, &config, async move {
                    let _ = stopped.await;
                })
                .await;
            });
        });
        let (addr, minted) = rx
            .recv_timeout(Duration::from_secs(60))
            .expect("the API started");
        Api {
            url: format!("http://{addr}"),
            signer,
            keys: minted,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    /// The development key minted under `name`.
    pub fn key(&self, name: &str) -> &str {
        &self
            .keys
            .iter()
            .find(|(n, _)| n == name)
            .expect("a key of that name")
            .1
    }

    /// An access token of the person `sub` holding `roles`.
    pub fn person(&self, sub: &str, roles: &[&str]) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let header = json!({"alg": "EdDSA", "kid": "k1", "typ": "JWT"});
        let claims = json!({"iss": ISSUER, "aud": AUDIENCE, "sub": sub, "iat": now, "nbf": now,
            "exp": now + 3000, "name": sub, "email": format!("{sub}@example.test"),
            "groups": roles.iter().map(|r| format!("rsh-{r}")).collect::<Vec<_>>()});
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let sig = self.signer.sign(input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
    }

    /// A run of `rsh` against this API with `token` as the credential.
    pub fn rsh(&self, token: &str) -> Rsh {
        rsh(&self.url).var("RSH_API_KEY", token)
    }

    /// Runs `args` and asserts exit 0; the credential must not be printed.
    #[track_caller]
    pub fn ok(&self, token: &str, args: &[&str]) -> Outcome {
        let o = self.rsh(token).args(args.iter().copied()).run();
        o.expect(0);
        assert!(!o.all().contains(token), "the credential was printed");
        o.assert_terminal_safe();
        o
    }
}

const ALL: &[&str] = &[
    "admin",
    "analyst",
    "intel",
    "detection",
    "deception",
    "auditor",
];

#[test]
fn a_person_and_a_key_are_who_they_say() {
    let api = Api::start(&[("viewer", &["viewer"])]);
    let ana = api.person("ana", ALL);
    let me = api.ok(&ana, &["-o", "json", "whoami"]).json();
    assert_eq!(me["kind"], "user", "{me}");
    let key = api.key("viewer").to_owned();
    let me = api.ok(&key, &["-o", "json", "whoami"]).json();
    assert_eq!(me["roles"], json!(["viewer"]), "{me}");
}

/// A fleet of every kind but campaigns. Invented names and documentation addresses: the values
/// are inputs for our own API, not a capture of anything.
fn fleet(password: &str, sensor_state: &str, token_note: &str) -> String {
    format!(
        r#"version: 1
sensors:
  - id: sns_0aaaaaaaaaeaa8aaaaaaaaaaaa
    name: edge-1
    group: eu-west
    addresses: [198.51.100.10, 198.51.100.11]
    tunnel_public_key: illustrative-not-a-key
    state: {sensor_state}
farm_nodes:
  - name: farm-1
    max_sessions: 64
    state: active
twin_pools:
  - name: linux-pool
    hypervisor: firecracker
    image: illustrative-image
    image_sha256: "0000000000000000000000000000000000000000000000000000000000000000"
    min_warm: 1
    max_size: 4
    idle_timeout_seconds: 300
    max_session_seconds: 1800
    limits: {{vcpus: 1, memory_mib: 512, disk_mib: 2048, bandwidth_kbps: 1024}}
profiles:
  - profile: illustrative-web@1.0
    bundle_sha256: "1111111111111111111111111111111111111111111111111111111111111111"
    channel: development
worlds:
  - id: wrl_0aaaaaaaaaeaa8aaaaaaaaaaaa
    slug: illustrative-corp
    organisation_name: Illustrative Corp
    country: fr
    sector: logistics
    people: 20
    sites: 1
    seed: 7
    reference_time: "2026-01-01T00:00:00Z"
personas:
  - id: prs_0aaaaaaaaaeaa8aaaaaaaaaaaa
    persona: web-1
    host: {{hostname: web-1, fqdn: web-1.corp.example}}
    os: {{family: linux, name: Illustrative Linux, version: "1.0"}}
    timezone: Europe/Paris
    install_date: "2025-01-01T00:00:00Z"
    last_boot: "2026-11-30T06:00:00.123456789Z"
    accounts:
      - {{username: svc-backup, role: service, honey: true, password: "{password}"}}
      - {{username: nobody, role: guest, disabled: true}}
decoys:
  - id: dcy_0aaaaaaaaaeaa8aaaaaaaaaaaa
    name: web-1
    persona: prs_0aaaaaaaaaeaa8aaaaaaaaaaaa
    profiles:
      - profile: illustrative-web@1.0
        surfaces: [{{port: 443, protocol: https}}]
    addresses: [198.51.100.10]
    sensor_group: eu-west
    exposure: internal
    lifecycle: active
honeytokens:
  - name: "backup share login "
    kind: credential
    description: "{token_note}"
    tags: [share, share, " backup "]
    placements:
      - {{decoy_id: dcy_0aaaaaaaaaeaa8aaaaaaaaaaaa, location: " /srv/backup/README "}}
"#
    )
}

/// `fleet plan --detailed-exitcode`: 0 when nothing differs, 8 when something does.
#[track_caller]
fn plan(api: &Api, token: &str, def: &std::path::Path) -> Outcome {
    api.rsh(token)
        .args(["fleet", "plan", "--detailed-exitcode", "-f"])
        .path_arg(def)
        .run()
}

#[test]
fn a_fleet_applied_to_the_real_api_converges() {
    let api = Api::start(&[("viewer", &["viewer"])]);
    let ana = api.person("ana", ALL);
    let dir = tempfile::tempdir().expect("dir");
    let def = dir.path().join("fleet.yaml");
    std::fs::write(
        &def,
        fleet("Summer-2026!", "active", "planted in the share"),
    )
    .expect("write");

    plan(&api, &ana, &def).expect(8);
    let o = api
        .rsh(&ana)
        .args(["fleet", "apply", "--yes", "-f"])
        .path_arg(&def)
        .run();
    o.expect(0);
    plan(&api, &ana, &def).expect(0);

    // A key that may not see honey passwords plans no change for them, and says so.
    let viewer = api.key("viewer").to_owned();
    let o = plan(&api, &viewer, &def);
    o.expect(0);
    assert!(o.all().contains("hidden"), "{}", o.all());
    assert!(!o.all().contains("Summer-2026!"), "{}", o.all());

    // Mutable members change and converge again; the password is masked in the plan.
    std::fs::write(&def, fleet("Winter-2026!", "draining", "moved")).expect("write");
    let o = plan(&api, &ana, &def);
    o.expect(8);
    assert!(!o.all().contains("Winter-2026!"), "{}", o.all());
    api.rsh(&ana)
        .args(["fleet", "apply", "--yes", "-f"])
        .path_arg(&def)
        .run()
        .expect(0);
    plan(&api, &ana, &def).expect(0);

    // What is fixed at creation is reported, not silently dropped.
    let text = std::fs::read_to_string(&def).expect("read");
    for (from, to, words) in [
        (
            "/srv/backup/README",
            "/srv/backup/OTHER",
            "fixed at creation",
        ),
        (
            "1111111111111111111111111111111111111111111111111111111111111111",
            "2222222222222222222222222222222222222222222222222222222222222222",
            "cannot change",
        ),
    ] {
        std::fs::write(&def, text.replace(from, to)).expect("write");
        let o = plan(&api, &ana, &def);
        assert_ne!(o.code, 0, "{}", o.all());
        assert!(o.all().contains(words), "{}", o.all());
    }
}

/// A file only its owner can read, as `rsh` asks of files holding secrets.
fn private_file(dir: &tempfile::TempDir, name: &str, content: &str) -> std::path::PathBuf {
    let path = dir.path().join(name);
    std::fs::write(&path, content).expect("write");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    path
}

fn at(path: &std::path::Path) -> String {
    format!("@{}", path.display())
}

/// The `id` of the row of a JSON list whose `name` (or `principal`) is `name`.
#[track_caller]
fn id_named(list: &Value, member: &str, name: &str) -> String {
    let rows = list["items"].as_array().expect("items");
    let row = rows
        .iter()
        .find(|r| r[member] == name || r["spec"][member] == name)
        .unwrap_or_else(|| panic!("no row with {member} = {name}: {list}"));
    row["id"]
        .as_str()
        .or_else(|| row["spec"]["id"].as_str())
        .expect("id")
        .to_owned()
}

#[test]
fn keys_and_grants_against_the_real_api() {
    let api = Api::start(&[]);
    let ana = api.person("ana", ALL);

    let created = api
        .ok(
            &ana,
            &[
                "-o", "json", "-y", "admin", "api-keys", "create", "--name", "ci", "--role",
                "viewer", "--reveal",
            ],
        )
        .json();
    let token = created
        .as_object()
        .expect("object")
        .values()
        .filter_map(Value::as_str)
        .find(|s| s.starts_with("rshk_"))
        .unwrap_or_else(|| panic!("no token in {created}"))
        .to_owned();
    let me = api.ok(&token, &["-o", "json", "whoami"]).json();
    assert_eq!(me["roles"], json!(["viewer"]), "{me}");

    let list = api
        .ok(&ana, &["-o", "json", "admin", "api-keys", "ls"])
        .json();
    assert!(!list.to_string().contains(&token), "{list}");
    let id = id_named(&list, "name", "ci");
    api.ok(&ana, &["admin", "api-keys", "get", &id]);
    api.ok(&ana, &["-y", "admin", "api-keys", "revoke", &id]);
    api.rsh(&token).args(["whoami"]).run().expect(3);

    api.ok(
        &ana,
        &[
            "-y",
            "admin",
            "grants",
            "create",
            "--principal",
            "user:bob",
            "--permission",
            "credentials.cleartext",
            "--reason",
            "case 12",
        ],
    );
    let grants = api
        .ok(&ana, &["-o", "json", "admin", "grants", "ls"])
        .json();
    let grant = id_named(&grants, "principal", "user:bob");
    api.ok(&ana, &["admin", "grants", "get", &grant]);
    api.ok(&ana, &["-y", "admin", "grants", "revoke", &grant]);
}

#[test]
fn integrations_keep_their_secrets_and_retention_is_previewed() {
    let api = Api::start(&[]);
    let ana = api.person("ana", ALL);
    let dir = tempfile::tempdir().expect("dir");
    let spec = private_file(
        &dir,
        "siem.json",
        r#"{"name":"siem","kind":"siem","endpoint":"https://siem.example.test/intake"}"#,
    );
    let secret = private_file(&dir, "token", "very-secret-token-value\n");
    let secret_arg = format!("token={}", at(&secret));

    api.ok(
        &ana,
        &[
            "-y",
            "admin",
            "integrations",
            "create",
            "--spec",
            &at(&spec),
            "--secret",
            &secret_arg,
        ],
    );
    let list = api
        .ok(&ana, &["-o", "json", "admin", "integrations", "ls"])
        .json();
    assert!(!list.to_string().contains("very-secret"), "{list}");
    let id = id_named(&list, "name", "siem");
    let got = api.ok(&ana, &["-o", "json", "admin", "integrations", "get", &id]);
    assert!(!got.all().contains("very-secret"), "{}", got.all());
    let replaced = private_file(
        &dir,
        "siem2.json",
        r#"{"name":"siem","kind":"siem","endpoint":"https://siem.example.test/v2","enabled":false}"#,
    );
    api.ok(
        &ana,
        &[
            "-y",
            "admin",
            "integrations",
            "replace",
            &id,
            "--spec",
            &at(&replaced),
        ],
    );
    let got = api.ok(&ana, &["-o", "json", "admin", "integrations", "get", &id]);
    assert!(got.out.contains("/v2"), "{}", got.out);
    api.ok(&ana, &["-y", "admin", "integrations", "delete", &id]);

    let shown = api
        .ok(&ana, &["-o", "json", "admin", "retention", "show"])
        .json();
    assert!(shown.is_object(), "{shown}");
    api.ok(
        &ana,
        &["admin", "retention", "preview", "--credentials-days", "1"],
    );
    let o = api
        .rsh(&ana)
        .args(["-y", "admin", "retention", "set", "--credentials-days", "1"])
        .run();
    // A change that deletes data takes a second person, or applies at once: never an error.
    assert!(o.code == 0 || o.code == 4, "{}", o.all());
}

#[test]
fn saved_searches_schedules_routes_and_windows_against_the_real_api() {
    let api = Api::start(&[]);
    let ana = api.person("ana", ALL);
    let dir = tempfile::tempdir().expect("dir");

    api.ok(
        &ana,
        &[
            "-y",
            "searches",
            "save",
            "--name",
            "high",
            "-q",
            "severity:high OR severity:critical",
        ],
    );
    let list = api.ok(&ana, &["-o", "json", "searches", "ls"]).json();
    let search = id_named(&list, "name", "high");
    api.ok(&ana, &["searches", "get", &search]);
    api.ok(&ana, &["searches", "run", &search]);
    api.ok(
        &ana,
        &["-y", "searches", "update", &search, "--sort", "-started_at"],
    );
    api.ok(&ana, &["-y", "searches", "delete", &search]);

    api.ok(
        &ana,
        &[
            "-y",
            "reports",
            "schedule",
            "--name",
            "weekly",
            "--kind",
            "weekly_soc_digest",
            "--cadence",
            "weekly",
            "--weekday",
            "monday",
            "--hour",
            "6",
            "--recipient",
            "group:soc",
        ],
    );
    let schedules = api.ok(&ana, &["-o", "json", "reports", "schedules"]).json();
    let schedule = id_named(&schedules, "name", "weekly");
    api.ok(&ana, &["-y", "reports", "schedule-pause", &schedule]);
    api.ok(&ana, &["-y", "reports", "schedule-resume", &schedule]);
    api.ok(&ana, &["-y", "reports", "schedule-delete", &schedule]);

    // An enabled route needs a running worker with a destination of its name; a disabled one
    // is stored without.
    let enabled = private_file(
        &dir,
        "enabled.json",
        r#"{"name":"chat-soc","channel":"chat","min_severity":"high"}"#,
    );
    let o = api
        .rsh(&ana)
        .args(["-y", "routes", "create", "--spec", &at(&enabled)])
        .run();
    o.expect(3);
    assert!(o.err.contains("no running worker"), "{}", o.err);
    let route = private_file(
        &dir,
        "route.json",
        r#"{"name":"chat-soc","channel":"chat","min_severity":"high","enabled":false}"#,
    );
    api.ok(&ana, &["-y", "routes", "create", "--spec", &at(&route)]);
    let routes = api.ok(&ana, &["-o", "json", "routes", "ls"]).json();
    let route = id_named(&routes, "name", "chat-soc");
    api.ok(
        &ana,
        &[
            "-y",
            "routes",
            "rate-limit",
            &route,
            "--max",
            "5",
            "--per",
            "1h",
        ],
    );
    api.ok(&ana, &["routes", "get", &route]);
    api.ok(&ana, &["-y", "routes", "delete", &route]);

    api.ok(
        &ana,
        &[
            "-y",
            "maintenance",
            "create",
            "--reason",
            "patching",
            "--start",
            "2027-01-05T22:00:00Z",
            "--end",
            "2027-01-05T23:00:00Z",
            "--sensor-group",
            "eu-west",
        ],
    );
    let windows = api.ok(&ana, &["-o", "json", "maintenance", "ls"]).json();
    let window = id_named(&windows, "reason", "patching");
    api.ok(&ana, &["-y", "maintenance", "delete", &window]);
}

#[test]
fn filters_reads_and_missing_objects_against_the_real_api() {
    let api = Api::start(&[("viewer", &["viewer"])]);
    let ana = api.person("ana", ALL);
    let viewer = api.key("viewer").to_owned();

    // The list's own field names decide, before the list is asked.
    let o = api
        .rsh(&viewer)
        .args(["sessions", "search", "-q", "nosuchfield:1"])
        .run();
    o.expect(2);
    assert!(o.err.contains("nosuchfield"), "{}", o.err);
    // Comparisons apply to numbers and dates only (the server says the same).
    let o = api
        .rsh(&viewer)
        .args(["sessions", "search", "-q", "severity:>=high"])
        .run();
    o.expect(2);
    assert!(o.err.contains("severity"), "{}", o.err);
    api.ok(
        &viewer,
        &[
            "sessions",
            "search",
            "-q",
            "-credentials:0 AND credentials:>=1",
            "--sort",
            "-started_at",
        ],
    );

    for args in [
        &["misses", "ls"][..],
        &["rule-drafts", "ls"],
        &["artifacts", "destinations"],
        &["cases", "ls"],
        &["exploits", "ls"],
        &["admin", "quarantines"],
    ] {
        let o = api.rsh(&ana).args(args.iter().copied()).run();
        o.expect(0);
    }

    // Objects that do not exist: a refusal with the API's code, never a success.
    let none = "ses_01majdv4fmfhrbsxzm940qv62y";
    for args in [
        &["sessions", "custody", none][..],
        &["sessions", "lab", none],
        &["hunt", "--session", none],
    ] {
        let o = api.rsh(&ana).args(args.iter().copied()).run();
        assert_eq!(o.code, 3, "{args:?}: {}", o.err);
        assert!(o.err.contains("not_found"), "{args:?}: {}", o.err);
    }

    // A viewer may not administer.
    let o = api.rsh(&viewer).args(["admin", "api-keys", "ls"]).run();
    o.expect(3);
    assert!(o.err.contains("forbidden"), "{}", o.err);
}

#[test]
fn rule_drafts_actors_and_archives_against_the_real_api() {
    let api = Api::start(&[]);
    let ana = api.person("ana", ALL);
    let dir = tempfile::tempdir().expect("dir");

    let spec = private_file(
        &dir,
        "draft.json",
        r#"{"name":"passwd read","format":"sigma",
            "conditions":[{"field":"http.uri","value":"/etc/passwd"}]}"#,
    );
    let created = api
        .ok(
            &ana,
            &[
                "-o",
                "json",
                "-y",
                "rule-drafts",
                "create",
                "--spec",
                &at(&spec),
            ],
        )
        .json();
    let list = api.ok(&ana, &["-o", "json", "rule-drafts", "ls"]).json();
    let draft = list["items"][0]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("no draft after {created}: {list}"))
        .to_owned();
    api.ok(&ana, &["rule-drafts", "get", &draft]);
    let rendered = api.ok(&ana, &["rule-drafts", "get", &draft, "--rendered"]);
    assert!(rendered.out.contains("/etc/passwd"), "{}", rendered.out);
    api.ok(
        &ana,
        &["-y", "rule-drafts", "replace", &draft, "--spec", &at(&spec)],
    );
    api.ok(&ana, &["-y", "rule-drafts", "delete", &draft]);

    // Actors and artifacts that do not exist: the request bodies pass the API's validation
    // (a bad body answers `validation_failed` before anything is looked up).
    let actor = "act_01majdv4fmfhrbsxzm940qv62y";
    let other = "act_01majdv4fmfhrbsxzm940qv62z";
    let sha = "0".repeat(64);
    let password = private_file(&dir, "password", "a-long-password\n");
    for args in [
        vec![
            "actors",
            "merge",
            actor,
            "--with",
            other,
            "--reason",
            "same tool",
            "--if-match",
            "\"1\"",
        ],
        vec![
            "actors",
            "split",
            actor,
            "--source",
            "ip:198.51.100.7",
            "--reason",
            "two people",
            "--if-match",
            "\"1\"",
        ],
        vec![
            "actors",
            "pin",
            actor,
            "--a",
            "ip:198.51.100.7",
            "--b",
            "ip:198.51.100.8",
            "--mode",
            "together",
            "--reason",
            "same key",
            "--if-match",
            "\"1\"",
        ],
        vec![
            "artifacts",
            "archive",
            &sha,
            "--reason",
            "needed for case 12",
            "--password-file",
            password.to_str().expect("path"),
        ],
    ] {
        let o = api
            .rsh(&ana)
            .args(std::iter::once("-y").chain(args.iter().copied()))
            .run();
        assert_eq!(o.code, 3, "{args:?}: {}", o.all());
        assert!(o.err.contains("not_found"), "{args:?}: {}", o.err);
        assert!(!o.all().contains("a-long-password"), "{}", o.all());
    }
}

/// Personas the campaign tests use (UUIDv7, as `rsh fleet new-id persona` prints them).
const SECOND_PERSONA: &str = "prs_01makj45t4ezz9vgmv3q248dnw";
const THIRD_PERSONA: &str = "prs_01makj45vyewk8a5pz861fxd5c";

/// The fleet of [`fleet`] with a third sensor address, two more personas and a campaign that
/// puts one of them on a decoy.
fn fleet_with_a_campaign() -> String {
    let base = fleet("Summer-2026!", "active", "planted in the share")
        .replace(
            "addresses: [198.51.100.10, 198.51.100.11]",
            "addresses: [198.51.100.10, 198.51.100.11, 198.51.100.12]",
        )
        .replace(
            "decoys:\n",
            &format!(
                "  - id: {SECOND_PERSONA}\n    persona: web-2\n    \
                 host: {{hostname: web-2, fqdn: web-2.corp.example}}\n    \
                 os: {{family: linux, name: Illustrative Linux, version: \"1.0\"}}\n    \
                 timezone: Europe/Paris\n    install_date: \"2025-01-01T00:00:00Z\"\n    \
                 last_boot: \"2026-11-30T06:00:00Z\"\n  - id: {THIRD_PERSONA}\n    persona: web-3\n    \
                 host: {{hostname: web-3, fqdn: web-3.corp.example}}\n    \
                 os: {{family: linux, name: Illustrative Linux, version: \"1.0\"}}\n    \
                 timezone: Europe/Paris\n    install_date: \"2025-01-01T00:00:00Z\"\n    \
                 last_boot: \"2026-11-30T06:00:00Z\"\ndecoys:\n"
            ),
        );
    format!(
        "{base}campaigns:\n  - template: illustrative-edge\n    personas: [{SECOND_PERSONA}]\n    \
         reason: a campaign of the test\n    name_prefix: edge\n"
    )
}

#[test]
fn a_campaign_applied_to_the_real_api_converges() {
    let api = Api::start(&[]);
    let ana = api.person("ana", ALL);
    let dir = tempfile::tempdir().expect("dir");
    let def = dir.path().join("fleet.yaml");
    std::fs::write(&def, fleet_with_a_campaign()).expect("write");

    let template = private_file(
        &dir,
        "template.json",
        r#"{"name":"illustrative-edge","profile":"illustrative-web@1.0",
            "surfaces":[{"port":443,"protocol":"https"}],"exposure":"internal",
            "placements":[{"sensor_group":"eu-west","count":1}]}"#,
    );
    // The template names a profile version, which the definition registers.
    let without = fleet_with_a_campaign();
    let without = without.split("campaigns:").next().expect("fleet");
    let first = dir.path().join("first.yaml");
    std::fs::write(&first, without).expect("write");
    api.rsh(&ana)
        .args(["fleet", "apply", "--yes", "-f"])
        .path_arg(&first)
        .run()
        .expect(0);
    api.ok(
        &ana,
        &[
            "-y",
            "api",
            "createCampaignTemplate",
            "--body",
            &at(&template),
        ],
    );
    let templates = api.ok(&ana, &["campaigns", "templates"]);
    assert!(
        templates.out.contains("illustrative-edge"),
        "{}",
        templates.out
    );

    plan(&api, &ana, &def).expect(8);
    let o = api
        .rsh(&ana)
        .args(["fleet", "apply", "--yes", "-f"])
        .path_arg(&def)
        .run();
    o.expect(0);
    // The campaign is recognised by the label its decoys carry: nothing is applied again.
    plan(&api, &ana, &def).expect(0);
    let decoys = api.ok(&ana, &["-o", "json", "decoys", "ls"]).json();
    let campaign = decoys["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|d| d["spec"]["persona"] == SECOND_PERSONA)
        .unwrap_or_else(|| panic!("no decoy of the campaign: {decoys}"));
    assert!(
        campaign["spec"]["labels"]["rsh.campaign"].is_string(),
        "{campaign}"
    );

    // The curated command, on the third persona.
    api.ok(
        &ana,
        &[
            "-y",
            "campaigns",
            "apply",
            "illustrative-edge",
            "--persona",
            THIRD_PERSONA,
            "--reason",
            "one more",
        ],
    );
    let o = api
        .rsh(&ana)
        .args([
            "-y",
            "campaigns",
            "apply",
            "illustrative-edge",
            "--persona",
            THIRD_PERSONA,
            "--reason",
            "again",
        ])
        .run();
    o.expect(3);
}

#[test]
fn cases_honeytokens_profiles_and_empty_lists_against_the_real_api() {
    let api = Api::start(&[]);
    let ana = api.person("ana", ALL);
    let dir = tempfile::tempdir().expect("dir");
    let def = dir.path().join("fleet.yaml");
    std::fs::write(
        &def,
        fleet("Summer-2026!", "active", "planted in the share"),
    )
    .expect("write");
    api.rsh(&ana)
        .args(["fleet", "apply", "--yes", "-f"])
        .path_arg(&def)
        .run()
        .expect(0);

    api.ok(
        &ana,
        &[
            "cases",
            "create",
            "--title",
            "credential reuse",
            "--severity",
            "high",
        ],
    );
    let list = api.ok(&ana, &["-o", "json", "cases", "ls"]).json();
    let case = id_named(&list, "title", "credential reuse");
    api.ok(
        &ana,
        &[
            "cases",
            "add-item",
            &case,
            "--kind",
            "note",
            "--text",
            "seen twice",
        ],
    );
    api.ok(
        &ana,
        &["cases", "update", &case, "--status", "investigating"],
    );
    let got = api.ok(&ana, &["-o", "json", "cases", "get", &case]);
    assert!(got.out.contains("investigating"), "{}", got.out);
    assert!(got.out.contains("seen twice"), "{}", got.out);

    let tokens = api.ok(&ana, &["-o", "json", "honeytokens", "ls"]).json();
    let token = id_named(&tokens, "name", "backup share login");
    let shown = api.ok(&ana, &["honeytokens", "get", &token]);
    assert!(shown.out.contains("backup share login"), "{}", shown.out);
    api.ok(&ana, &["honeytokens", "trips"]);

    let profiles = api.ok(&ana, &["profiles", "ls"]);
    assert!(
        profiles.out.contains("illustrative-web"),
        "{}",
        profiles.out
    );
    api.rsh(&ana)
        .args(["profiles", "scorecard", "illustrative-web"])
        .run()
        .expect(0);

    for args in [
        &["credentials", "attempts"][..],
        &["credentials", "matches"],
        &["novelty", "ls"],
        &["disclosures", "ls"],
        &["artifacts", "ls"],
        &["artifacts", "destinations"],
        &["misses", "ls"],
        &["exploits", "ls"],
        &["alerts", "ls"],
        &["admin", "quarantines"],
        &["kill-switch", "ls"],
        &["approvals", "ls"],
        &["feeds", "ls"],
    ] {
        api.ok(&ana, args);
    }
    let csv = dir.path().join("attempts.csv");
    api.rsh(&ana)
        .args([
            "credentials",
            "export",
            "--list",
            "attempts",
            "--format",
            "csv",
            "--out",
        ])
        .path_arg(&csv)
        .run()
        .expect(0);
    assert!(csv.exists());
}
