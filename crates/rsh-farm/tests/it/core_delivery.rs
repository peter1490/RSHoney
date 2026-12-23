//! What the control plane delivers: a node pulls the personas and profile releases its decoys
//! refer to, serves them, keeps them, and refuses what it cannot verify.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use ed25519_dalek::Signer as _;
use parking_lot::Mutex;
use rsh_base::{BoxFuture, Env, SystemEnv};
use rsh_core::digest::Sha256Digest;
use rsh_core::fleet::Decoy;
use rsh_core::fleet::catalogue::{
    CatalogueItemKind, ContentFailure, ContentSource, DecoyFailureCode, DocumentFailure,
    NodeCatalogue, NodeReport, ObjectRef, PersonaEntry, ReleaseEntry, WorldEntry,
};
use rsh_core::fleet::signing::{SigningKey, TrustedKeys, generate_signing_key};
use rsh_core::ids::PersonaId;
use rsh_core::persona::Persona;
use rsh_core::{ProfileRef, Timestamp};
use rsh_farm::FarmError;
use rsh_farm::catalog::Catalog;
use rsh_farm::catalog::delivery::{
    CatalogueSource, Delivery, DiskStorage, FetchError, Storage, Wanted,
};
use rsh_farm::config::{BundleLocation, NodeConfig};
use rsh_farm::desired::StateSource;
use rsh_farm::frontend::Endpoint;
use rsh_farm::node::{Node, NodeHandle, NodeOptions};
use rsh_profile::{LoadOptions, build_manifest, manifest_yaml, read_dir_files};
use rsh_recorder::MemorySink;

use crate::common;
use common::*;

/// The id of the key the test releases are signed with.
const RELEASE_KEY: &str = "release-test";

#[derive(Default)]
struct ControlPlane {
    desired: Vec<u8>,
    catalogue: Option<Vec<u8>>,
    objects: BTreeMap<Sha256Digest, Vec<u8>>,
    down: bool,
    /// Object requests still to be answered "too many requests".
    busy: u32,
    /// Object requests answered before the control plane stops answering.
    quota: Option<u32>,
    /// Worlds of the next catalogue: id and the bytes the object store answers for it.
    worlds: Vec<(String, WorldEntry, Vec<u8>)>,
    /// The node the next desired state and the next catalogue name.
    audience: (Option<String>, Option<String>),
    reports: Vec<NodeReport>,
    /// Every object asked for.
    asked: Vec<Sha256Digest>,
}

#[derive(Clone, Default)]
struct Cp(Arc<Mutex<ControlPlane>>);

impl StateSource for Cp {
    fn describe(&self) -> String {
        "test control plane".into()
    }

    fn fetch(&self) -> BoxFuture<'_, Result<Vec<u8>, FarmError>> {
        Box::pin(async move {
            let cp = self.0.lock();
            if cp.down {
                return Err(FarmError::Pull("down".into()));
            }
            Ok(cp.desired.clone())
        })
    }
}

impl CatalogueSource for Cp {
    fn describe(&self) -> String {
        "test control plane".into()
    }

    fn catalogue(&self, _max: u64) -> BoxFuture<'_, Result<Option<Vec<u8>>, FetchError>> {
        Box::pin(async move {
            let cp = self.0.lock();
            if cp.down {
                return Err(FetchError::Unreachable("down".into()));
            }
            Ok(cp.catalogue.clone())
        })
    }

    fn object(
        &self,
        sha256: Sha256Digest,
        _max: u64,
    ) -> BoxFuture<'_, Result<Vec<u8>, FetchError>> {
        Box::pin(async move {
            let mut cp = self.0.lock();
            if cp.down {
                return Err(FetchError::Unreachable("down".into()));
            }
            if let Some(left) = cp.quota {
                let Some(left) = left.checked_sub(1) else {
                    return Err(FetchError::Unreachable("quota".into()));
                };
                cp.quota = Some(left);
            }
            cp.asked.push(sha256);
            if cp.busy > 0 {
                cp.busy -= 1;
                return Err(FetchError::Busy(Duration::ZERO));
            }
            cp.objects.get(&sha256).cloned().ok_or(FetchError::Missing)
        })
    }

    fn report<'a>(&'a self, report: &'a NodeReport) -> BoxFuture<'a, Result<(), FetchError>> {
        Box::pin(async move {
            let mut cp = self.0.lock();
            if cp.down {
                return Err(FetchError::Unreachable("down".into()));
            }
            report.check().expect("a report within bounds");
            cp.reports.push(report.clone());
            Ok(())
        })
    }
}

/// A release as the control plane holds it: its files, signed.
#[derive(Clone)]
struct Release {
    profile: ProfileRef,
    files: BTreeMap<String, Bytes>,
}

fn profile() -> ProfileRef {
    PROFILE.parse().expect("profile")
}

/// The illustrative bundle, made different by `revision`, signed by `key`.
fn release(revision: &str, key: &ed25519_dalek::SigningKey) -> Release {
    release_with(revision, key, |profile| profile)
}

/// A measured byte parity under the bundle's own threshold.
fn fail_the_gate(profile: String) -> String {
    let passed = "bytes: { state: passed, value: 0.93,";
    assert!(profile.contains(passed), "the bundle's measurement moved");
    profile.replace(passed, "bytes: { state: passed, value: 0.80,")
}

/// [`release`], with `edit` applied to its `profile.yaml`.
fn release_with(
    revision: &str,
    key: &ed25519_dalek::SigningKey,
    edit: fn(String) -> String,
) -> Release {
    let mut files =
        read_dir_files(&bundle_dir(), &LoadOptions::default()).expect("the illustrative bundle");
    files.remove("manifest.yaml");
    files.remove("signature.yaml");
    let mut spec = edit(String::from_utf8(files["profile.yaml"].to_vec()).expect("text"));
    spec.push_str(&format!("\n# revision {revision}\n"));
    files.insert("profile.yaml".into(), spec.into());
    seal(files, key)
}

/// Adds the manifest and its signature to `files`.
fn seal(mut files: BTreeMap<String, Bytes>, key: &ed25519_dalek::SigningKey) -> Release {
    let manifest = manifest_yaml(&build_manifest(&files));
    let signature =
        base64::engine::general_purpose::STANDARD.encode(key.sign(manifest.as_bytes()).to_bytes());
    files.insert("manifest.yaml".into(), manifest.into_bytes().into());
    files.insert(
        "signature.yaml".into(),
        format!("algorithm: ed25519\nkey_id: {RELEASE_KEY}\nsignature: {signature}\n")
            .into_bytes()
            .into(),
    );
    Release {
        profile: profile(),
        files,
    }
}

impl Release {
    fn entry(&self) -> ReleaseEntry {
        ReleaseEntry {
            profile: self.profile.clone(),
            manifest: ObjectRef::of(&self.files["manifest.yaml"]),
            signature: self.files.get("signature.yaml").map(|s| ObjectRef::of(s)),
        }
    }

    fn digest(&self) -> Sha256Digest {
        Sha256Digest::of(&self.files["manifest.yaml"])
    }
}

/// The illustrative persona as the control plane serves it: its JSON, under `id`, with the
/// version label `label`.
fn persona(id: PersonaId, label: &str) -> Vec<u8> {
    let path = crate_dir().join("tests/fixtures/illustrative-persona-gw-edge-01.yaml");
    let text = std::fs::read_to_string(path).expect("fixture");
    let mut persona = Persona::from_yaml_str(&text).expect("persona");
    persona.id = Some(id);
    persona
        .facts
        .insert("revision".into(), serde_json::json!(label));
    serde_json::to_vec(&persona).expect("json")
}

struct Test {
    cp: Cp,
    fleet: Fleet,
    signer: ed25519_dalek::SigningKey,
    dir: tempfile::TempDir,
    /// Where every node of the test publishes its events.
    events: Arc<TestPublisher>,
}

impl Test {
    fn new() -> Self {
        Self {
            cp: Cp::default(),
            fleet: Fleet::new(),
            signer: ed25519_dalek::SigningKey::from_bytes(&[42; 32]),
            dir: tempfile::tempdir().expect("tempdir"),
            events: Arc::new(TestPublisher::default()),
        }
    }

    /// The default decoy, clear HTTP only.
    fn decoy(&self) -> Decoy {
        self.fleet
            .decoy_with(&self.fleet.decoy, DECOY_IP, vec![Fleet::surface_http()])
    }

    /// Publishes `generation`: a desired state and the node catalogue naming `personas` and
    /// `releases`, with every object.
    fn publish(
        &self,
        generation: u64,
        decoys: Vec<Decoy>,
        personas: &[(PersonaId, Vec<u8>)],
        releases: &[Release],
    ) {
        self.publish_signed(generation, decoys, personas, releases, &self.fleet.key);
    }

    fn publish_signed(
        &self,
        generation: u64,
        decoys: Vec<Decoy>,
        personas: &[(PersonaId, Vec<u8>)],
        releases: &[Release],
        catalogue_key: &SigningKey,
    ) {
        let mut cp = self.cp.0.lock();
        let mut catalogue = NodeCatalogue::empty(generation, Timestamp::now(&SystemEnv::new()));
        for (id, bytes) in personas {
            let object = ObjectRef::of(bytes);
            catalogue.personas.push(PersonaEntry {
                id: *id,
                sha256: object.sha256,
                size: object.size,
            });
            cp.objects.insert(object.sha256, bytes.clone());
        }
        for release in releases {
            catalogue.releases.push(release.entry());
            for bytes in release.files.values() {
                cp.objects.insert(Sha256Digest::of(bytes), bytes.to_vec());
            }
        }
        catalogue.audience = cp.audience.1.clone();
        let worlds = cp.worlds.clone();
        for (_, entry, bytes) in worlds {
            cp.objects.insert(entry.sha256, bytes);
            catalogue.worlds.push(entry);
        }
        let document = catalogue
            .sign(catalogue_key, &self.fleet.key_id)
            .expect("sign");
        cp.catalogue = Some(serde_json::to_vec(&document).expect("json"));
        let mut state = self.fleet.state(generation, decoys);
        state.audience = cp.audience.0.clone();
        cp.desired = self.fleet.signed(&state);
    }

    /// The node's configuration: nothing but what the control plane delivers, signed
    /// releases only.
    fn config(&self) -> NodeConfig {
        let mut config = base_config(self.dir.path(), &self.fleet);
        config.catalog.personas.clear();
        config.catalog.bundles.clear();
        config.catalog.require_bundle_signature = true;
        config.catalog.bundle_keys.insert(
            RELEASE_KEY.into(),
            hex::encode(self.signer.verifying_key().to_bytes()),
        );
        config
    }

    async fn start(&self, config: NodeConfig) -> NodeHandle {
        let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
        let mut options = NodeOptions::new(env);
        options.publisher = Some(self.events.clone());
        options.object_sink = Some(Arc::new(MemorySink::new()));
        options.sources = Some(vec![Arc::new(self.cp.clone())]);
        options.catalogue_source = Some(Arc::new(self.cp.clone()));
        Node::start(config, options).await.expect("node start")
    }

    fn report(&self) -> NodeReport {
        self.cp.0.lock().reports.last().cloned().expect("a report")
    }

    fn down(&self, down: bool) {
        self.cp.0.lock().down = down;
    }

    fn delivery_dir(&self) -> PathBuf {
        self.dir.path().join("state/delivery")
    }
}

/// The answer of the decoy at `ip` to the golden request, when it is served.
async fn favicon(node: &NodeHandle, ip: [u8; 4]) -> Option<Vec<u8>> {
    let addr = node.bound(&Endpoint::tcp(decoy_addr(ip, 80)))?;
    Some(http_once(addr, &get_request("/favicon.ico")).await)
}

fn problem(report: &NodeReport, kind: CatalogueItemKind) -> Option<ContentFailure> {
    report
        .problems
        .iter()
        .find(|p| p.kind == kind)
        .map(|p| p.code)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_serves_what_the_control_plane_delivers_and_says_so() {
    let test = Test::new();
    let v1 = release("1", &test.signer);
    test.publish(
        1,
        vec![test.decoy()],
        &[(test.fleet.persona, persona(test.fleet.persona, "a"))],
        std::slice::from_ref(&v1),
    );
    // The control plane asks the node to slow down: it does, and gets everything.
    test.cp.0.lock().busy = 3;
    let node = test.start(test.config()).await;

    assert_eq!(favicon(&node, DECOY_IP).await, Some(golden("favicon.http")));
    let report = test.report();
    assert_eq!(report.desired_generation, Some(1), "{report:?}");
    assert_eq!(report.catalogue_generation, Some(1), "{report:?}");
    assert_eq!(report.problems, vec![], "{report:?}");
    assert_eq!(report.failed, vec![], "{report:?}");
    let [used] = report.releases.as_slice() else {
        panic!("{report:?}");
    };
    assert_eq!(used.profile, profile());
    assert_eq!(used.bundle_sha256, v1.digest());
    assert_eq!(used.source, ContentSource::Delivered);
    assert_eq!(used.decoys, vec![test.fleet.decoy]);

    // Stored by hash, readable by the node only.
    let objects: Vec<PathBuf> = std::fs::read_dir(test.delivery_dir().join("objects"))
        .expect("stored objects")
        .map(|e| e.expect("entry").path())
        .collect();
    assert_eq!(objects.len(), v1.files.len() + 1, "{objects:?}");
    for path in &objects {
        let name = path.file_name().and_then(|n| n.to_str()).expect("name");
        let bytes = std::fs::read(path).expect("object");
        assert_eq!(Sha256Digest::of(&bytes).to_hex(), name);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{name}");
        }
    }

    // A second poll with nothing new rebuilds nothing and sends nothing again.
    let sent = test.cp.0.lock().reports.len();
    assert!(node.poll_now().await.expect("poll").is_none());
    assert_eq!(test.cp.0.lock().reports.len(), sent);
    node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_decoy_labelled_for_another_node_is_neither_served_nor_fetched() {
    let test = Test::new();
    let theirs = PersonaId::generate(&SystemEnv::new());
    let mine = test.decoy();
    let mut other =
        test.fleet
            .decoy_with(&test.fleet.decoy2, DECOY2_IP, vec![Fleet::surface_http()]);
    other.persona = theirs;
    other
        .labels
        .insert("rsh.farm-node".into(), "another-node".into());
    let secret = persona(theirs, "theirs");
    test.publish(
        1,
        vec![mine, other.clone()],
        &[
            (test.fleet.persona, persona(test.fleet.persona, "a")),
            (theirs, secret.clone()),
        ],
        &[release("1", &test.signer)],
    );
    // The default assignment is every decoy that no label gives to another node.
    let node = test.start(test.config()).await;
    let report = node.report().expect("report");
    assert_eq!(
        report.added,
        vec![test.fleet.decoy.to_string()],
        "{report:?}"
    );
    assert_eq!(favicon(&node, DECOY2_IP).await, None);
    assert!(
        !test.cp.0.lock().asked.contains(&Sha256Digest::of(&secret)),
        "the other node's persona was fetched"
    );

    // A decoy given to another node is stopped here.
    let mut moved = test.decoy();
    moved
        .labels
        .insert("rsh.farm-node".into(), "another-node".into());
    test.publish(
        2,
        vec![moved, other],
        &[
            (test.fleet.persona, persona(test.fleet.persona, "a")),
            (theirs, secret),
        ],
        &[release("1", &test.signer)],
    );
    let report = node.poll_now().await.expect("poll").expect("applied");
    assert_eq!(
        report.removed,
        vec![test.fleet.decoy.to_string()],
        "{report:?}"
    );
    node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_version_that_cannot_be_built_is_not_built_again_until_something_changes() {
    let test = Test::new();
    let decoy = test.fleet.decoy_with(
        &test.fleet.decoy,
        DECOY_IP,
        vec![Fleet::surface_http(), Fleet::surface_https()],
    );
    let v1 = release("1", &test.signer);
    test.publish(
        1,
        vec![decoy.clone()],
        &[(test.fleet.persona, persona(test.fleet.persona, "a"))],
        std::slice::from_ref(&v1),
    );
    let certificates = test.dir.path().join("certificates");
    std::fs::create_dir(&certificates).expect("dir");
    let mut config = test.config();
    config.catalog.certificates_dir = Some(certificates.clone());
    let node = test.start(config).await;
    assert_eq!(node.report().expect("report").added.len(), 1);

    // The new persona names a certificate the node does not have.
    let mut broken: Persona =
        serde_json::from_slice(&persona(test.fleet.persona, "b")).expect("persona");
    broken.certificates[0].template = Some("not-yet-there".into());
    test.publish(
        2,
        vec![decoy],
        &[(
            test.fleet.persona,
            serde_json::to_vec(&broken).expect("json"),
        )],
        &[v1],
    );
    let report = node.poll_now().await.expect("poll").expect("applied");
    assert_eq!(
        report.rolled_back,
        vec![test.fleet.decoy.to_string()],
        "{report:?}"
    );
    for _ in 0..3 {
        assert_eq!(node.poll_now().await.expect("poll"), None);
    }
    assert_eq!(favicon(&node, DECOY_IP).await, Some(golden("favicon.http")));
    assert_eq!(
        test.report().failed.first().map(|f| f.code),
        Some(DecoyFailureCode::BuildFailed)
    );

    // The certificate turns up: the version is built.
    std::fs::copy(
        crate_dir().join("../rsh-tls/tests/fixtures/illustrative-chain-rsa.yaml"),
        certificates.join("not-yet-there.yaml"),
    )
    .expect("certificate");
    let report = node.poll_now().await.expect("poll").expect("applied");
    assert_eq!(
        report.changed,
        vec![test.fleet.decoy.to_string()],
        "{report:?}"
    );
    assert_eq!(test.report().failed, vec![]);
    node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_release_larger_than_one_round_can_fetch_is_completed_over_several() {
    let test = Test::new();
    let v1 = release("1", &test.signer);
    test.publish(
        1,
        vec![test.decoy()],
        &[(test.fleet.persona, persona(test.fleet.persona, "a"))],
        std::slice::from_ref(&v1),
    );
    assert!(v1.files.len() > 4, "the release fits in one round");
    test.cp.0.lock().quota = Some(3);
    let node = test.start(test.config()).await;
    assert_eq!(favicon(&node, DECOY_IP).await, None);
    for _ in 0..v1.files.len() {
        test.cp.0.lock().quota = Some(3);
        let _ = node.poll_now().await.expect("poll");
        if favicon(&node, DECOY_IP).await.is_some() {
            break;
        }
    }
    assert_eq!(favicon(&node, DECOY_IP).await, Some(golden("favicon.http")));
    let mut asked = test.cp.0.lock().asked.clone();
    let all = asked.len();
    asked.sort_unstable();
    asked.dedup();
    assert_eq!(asked.len(), all, "an object was fetched twice");
    node.shutdown().await;
}

/// The lab that measures and the node are built with different features of `serde_json`: the
/// measurement has to be recognised here all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_requires_the_gate_serves_a_release_that_passed_it() {
    let test = Test::new();
    test.publish(
        1,
        vec![test.decoy()],
        &[(test.fleet.persona, persona(test.fleet.persona, "a"))],
        &[release("1", &test.signer)],
    );
    let mut config = test.config();
    config.catalog.require_gate_pass = true;
    let node = test.start(config).await;
    assert!(favicon(&node, DECOY_IP).await.is_some());
    assert_eq!(problem(&test.report(), CatalogueItemKind::Release), None);
    node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_node_s_own_limits_and_policy_refuse_a_delivered_release() {
    let v1 = release("1", &Test::new().signer);
    let failing = release_with("1", &Test::new().signer, fail_the_gate);
    let other = release("2", &Test::new().signer);
    let persona_len = persona(Fleet::new().persona, "a").len() as u64;
    let head = v1.files["manifest.yaml"].len() as u64 + v1.files["signature.yaml"].len() as u64;
    let total: u64 = v1.files.values().map(|f| f.len() as u64).sum();
    let files = v1.files.len() - 2;
    type Change = Box<dyn Fn(&mut NodeConfig)>;
    // What the node's configuration says, the code the release is refused with, and how many
    // objects of the release were asked for (none of the files of one refused beforehand).
    let cases: Vec<(&str, &Release, Change, ContentFailure, usize)> = vec![
        (
            "pinned to another manifest",
            &v1,
            Box::new(move |c| {
                c.catalog.bundles.insert(
                    PROFILE.into(),
                    BundleLocation::Pinned {
                        path: bundle_dir(),
                        sha256: other.digest().to_hex(),
                    },
                );
            }),
            ContentFailure::Mismatch,
            files + 2,
        ),
        (
            "the fidelity gate required",
            &failing,
            Box::new(|c| c.catalog.require_gate_pass = true),
            ContentFailure::Invalid,
            files + 2,
        ),
        (
            "more files than allowed",
            &v1,
            Box::new(move |c| c.catalog.delivery.max_files = files - 1),
            ContentFailure::TooLarge,
            2,
        ),
        (
            "more bytes than a release may be",
            &v1,
            Box::new(move |c| c.catalog.delivery.max_release_bytes = total - 1),
            ContentFailure::TooLarge,
            2,
        ),
        (
            "no room in the store",
            &v1,
            Box::new(move |c| {
                c.catalog.delivery.max_store_bytes = persona_len + head + 10;
            }),
            ContentFailure::Storage,
            2,
        ),
    ];
    for (case, release, change, code, asked) in cases {
        let test = Test::new();
        test.publish(
            1,
            vec![test.decoy()],
            &[(test.fleet.persona, persona(test.fleet.persona, "a"))],
            std::slice::from_ref(release),
        );
        let mut config = test.config();
        change(&mut config);
        let node = test.start(config).await;
        assert_eq!(favicon(&node, DECOY_IP).await, None, "{case}");
        assert_eq!(
            problem(&test.report(), CatalogueItemKind::Release),
            Some(code),
            "{case}"
        );
        // The persona is the other request.
        assert_eq!(test.cp.0.lock().asked.len(), asked + 1, "{case}");
        node.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreachable_control_plane_leaves_the_last_version_served_across_a_restart() {
    let test = Test::new();
    test.publish(
        1,
        vec![test.decoy()],
        &[(test.fleet.persona, persona(test.fleet.persona, "a"))],
        &[release("1", &test.signer)],
    );
    let node = test.start(test.config()).await;
    test.down(true);
    assert!(node.poll_now().await.is_err());
    assert_eq!(favicon(&node, DECOY_IP).await, Some(golden("favicon.http")));
    node.shutdown().await;

    let node = test.start(test.config()).await;
    assert_eq!(node.generation(), Some(1));
    assert_eq!(favicon(&node, DECOY_IP).await, Some(golden("favicon.http")));
    node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_rebuilds_the_decoys_that_use_it_and_no_other() {
    let test = Test::new();
    let other = PersonaId::generate(&SystemEnv::new());
    let first = test.decoy();
    let mut second =
        test.fleet
            .decoy_with(&test.fleet.decoy2, DECOY2_IP, vec![Fleet::surface_http()]);
    second.persona = other;
    let decoys = vec![first, second];
    let v1 = release("1", &test.signer);
    let kept = persona(other, "a");
    let old = persona(test.fleet.persona, "a");
    test.publish(
        1,
        decoys.clone(),
        &[(test.fleet.persona, old.clone()), (other, kept.clone())],
        std::slice::from_ref(&v1),
    );
    let node = test.start(test.config()).await;
    assert_eq!(node.report().expect("report").added.len(), 2);

    // One persona changes: its decoy only.
    test.publish(
        2,
        decoys.clone(),
        &[
            (test.fleet.persona, persona(test.fleet.persona, "b")),
            (other, kept.clone()),
        ],
        &[v1],
    );
    let report = node.poll_now().await.expect("poll").expect("applied");
    assert_eq!(
        report.changed,
        vec![test.fleet.decoy.to_string()],
        "{report:?}"
    );
    assert_eq!(
        report.unchanged,
        vec![test.fleet.decoy2.to_string()],
        "{report:?}"
    );
    let replaced = test
        .delivery_dir()
        .join("objects")
        .join(Sha256Digest::of(&old).to_hex());
    assert!(!replaced.exists(), "the replaced persona is removed");

    // The release both use changes: both.
    let v2 = release("2", &test.signer);
    test.publish(
        3,
        decoys,
        &[
            (test.fleet.persona, persona(test.fleet.persona, "b")),
            (other, kept),
        ],
        std::slice::from_ref(&v2),
    );
    let report = node.poll_now().await.expect("poll").expect("applied");
    assert_eq!(report.changed.len(), 2, "{report:?}");
    let [used] = test
        .report()
        .releases
        .clone()
        .try_into()
        .expect("one release");
    let used: rsh_core::fleet::catalogue::ReleaseInUse = used;
    assert_eq!(used.bundle_sha256, v2.digest());
    assert_eq!(used.decoys.len(), 2);
    node.shutdown().await;
}

/// What is wrong with a newer release.
#[derive(Clone, Copy, Debug)]
enum Defect {
    /// A file is not the one the manifest lists.
    Tampered,
    /// Signed by a key the node does not pin.
    UntrustedSigner,
    Unsigned,
    MissingObject,
    OverSize,
    /// A bundle that does not load.
    Broken,
    /// Another profile than the one it is published as.
    OtherProfile,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_release_that_cannot_be_verified_is_refused_and_the_running_one_stays() {
    let test = Test::new();
    let personas = [(test.fleet.persona, persona(test.fleet.persona, "a"))];
    let v1 = release("1", &test.signer);
    test.publish(1, vec![test.decoy()], &personas, std::slice::from_ref(&v1));
    let mut config = test.config();
    config.catalog.delivery.max_file_bytes = 1 << 20;
    let node = test.start(config).await;

    let cases = [
        (Defect::Tampered, ContentFailure::Mismatch),
        (Defect::UntrustedSigner, ContentFailure::BadSignature),
        (Defect::Unsigned, ContentFailure::Unsigned),
        (Defect::MissingObject, ContentFailure::Missing),
        (Defect::OverSize, ContentFailure::TooLarge),
        (Defect::Broken, ContentFailure::Invalid),
        (Defect::OtherProfile, ContentFailure::Invalid),
    ];
    for (generation, (defect, expected)) in (2u64..).zip(cases) {
        let tag = format!("{generation}");
        let mut next = release(&tag, &test.signer);
        match defect {
            Defect::UntrustedSigner => {
                next = release(&tag, &ed25519_dalek::SigningKey::from_bytes(&[7; 32]));
            }
            Defect::Unsigned => {
                next.files.remove("signature.yaml");
            }
            Defect::OverSize => {
                let mut files = next.files.clone();
                files.remove("manifest.yaml");
                files.remove("signature.yaml");
                let big = vec![b'x'; 2 << 20];
                let name = format!("blobs/{}", Sha256Digest::of(&big).to_hex());
                files.insert(name, big.into());
                next = seal(files, &test.signer);
            }
            Defect::Broken => {
                let mut files = next.files.clone();
                files.remove("manifest.yaml");
                files.remove("signature.yaml");
                files.insert(
                    "profile.yaml".into(),
                    format!("not: [a, profile] # {tag}").into_bytes().into(),
                );
                next = seal(files, &test.signer);
            }
            Defect::OtherProfile => {
                next.profile = format!("{}@9.9.9", profile().name())
                    .parse()
                    .expect("profile");
            }
            Defect::Tampered | Defect::MissingObject => {}
        }
        let decoy = {
            let mut decoy = test.decoy();
            if let Some(binding) = decoy.profiles.first_mut() {
                binding.profile = next.profile.clone();
            }
            decoy
        };
        test.publish(
            generation,
            vec![decoy],
            &personas,
            std::slice::from_ref(&next),
        );
        let changed_file = Sha256Digest::of(&next.files["profile.yaml"]);
        match defect {
            Defect::Tampered => {
                test.cp
                    .0
                    .lock()
                    .objects
                    .insert(changed_file, b"something else".to_vec());
            }
            Defect::MissingObject => {
                test.cp.0.lock().objects.remove(&changed_file);
            }
            _ => {}
        }
        let _ = node.poll_now().await.expect("poll");
        let report = test.report();
        assert_eq!(
            problem(&report, CatalogueItemKind::Release),
            Some(expected),
            "{defect:?}: {report:?}"
        );
        // The decoy keeps answering with the release it has.
        assert_eq!(
            favicon(&node, DECOY_IP).await,
            Some(golden("favicon.http")),
            "{defect:?}"
        );
        let running = report.releases.first().map(|r| r.bundle_sha256);
        if !matches!(defect, Defect::OtherProfile) {
            assert_eq!(running, Some(v1.digest()), "{defect:?}: {report:?}");
        } else {
            // It never held 9.9.9: the decoy's published version is not built.
            assert_eq!(
                report.failed.first().map(|f| f.code),
                Some(DecoyFailureCode::ContentUnavailable),
                "{report:?}"
            );
        }
    }
    node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_older_or_forged_catalogue_changes_nothing() {
    let test = Test::new();
    let personas = [(test.fleet.persona, persona(test.fleet.persona, "a"))];
    let v1 = release("1", &test.signer);
    test.publish(5, vec![test.decoy()], &personas, std::slice::from_ref(&v1));
    let node = test.start(test.config()).await;
    let current = test.cp.0.lock().desired.clone();

    // A replayed older publication.
    test.publish(
        4,
        vec![test.decoy()],
        &personas,
        &[release("old", &test.signer)],
    );
    test.cp.0.lock().desired = current.clone();
    assert!(node.poll_now().await.expect("poll").is_none());
    let report = test.report();
    assert_eq!(
        problem(&report, CatalogueItemKind::Catalogue),
        Some(ContentFailure::Outdated),
        "{report:?}"
    );

    // A catalogue signed by a key the node does not pin.
    let forger = generate_signing_key(&SystemEnv::new());
    test.publish_signed(
        6,
        vec![test.decoy()],
        &personas,
        &[release("forged", &test.signer)],
        &forger,
    );
    test.cp.0.lock().desired = current;
    assert!(node.poll_now().await.expect("poll").is_none());
    let report = test.report();
    assert_eq!(
        problem(&report, CatalogueItemKind::Catalogue),
        Some(ContentFailure::BadSignature),
        "{report:?}"
    );
    assert_eq!(report.catalogue_generation, Some(5));
    assert_eq!(
        report.releases.first().map(|r| r.bundle_sha256),
        Some(v1.digest())
    );
    assert_eq!(favicon(&node, DECOY_IP).await, Some(golden("favicon.http")));
    node.shutdown().await;
}

/// Asks for the route the profile's handler module serves, and says why the decoy had no
/// answer: the module of the illustrative bundle is a stand-in the host cannot load, so
/// `handler_failed` means it was given to the host and `handler_unavailable` that there was
/// no host for it.
async fn handler_miss(test: &Test, node: &NodeHandle) -> &'static str {
    let addr = node
        .bound(&Endpoint::tcp(decoy_addr(DECOY_IP, 80)))
        .expect("served");
    let request =
        format!("POST /api/diagnostics HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: 1\r\n\r\nx");
    let seen = test.events.messages().len();
    let _ = http_once(addr, request.as_bytes()).await;
    for _ in 0..200 {
        for message in test.events.messages().iter().skip(seen) {
            let text = String::from_utf8_lossy(&message.payload);
            for reason in ["handler_failed", "handler_unavailable"] {
                if text.contains(reason) {
                    return reason;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    "no miss"
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handler_modules_run_only_from_a_release_with_a_verified_signature() {
    let test = Test::new();
    let personas = [(test.fleet.persona, persona(test.fleet.persona, "a"))];
    let signed = release("1", &test.signer);
    assert!(signed.files.keys().any(|f| f.starts_with("handlers/")));
    let mut unsigned = signed.clone();
    unsigned.files.remove("signature.yaml");
    // A node that takes unsigned releases.
    let mut config = test.config();
    config.catalog.require_bundle_signature = false;
    test.publish(1, vec![test.decoy()], &personas, &[unsigned]);
    let node = test.start(config).await;
    // The release is served, its WebAssembly has no host.
    assert_eq!(favicon(&node, DECOY_IP).await, Some(golden("favicon.http")));
    assert_eq!(handler_miss(&test, &node).await, "handler_unavailable");

    // The same release with a signature the node verifies: the decoy is rebuilt.
    test.publish(2, vec![test.decoy()], &personas, &[signed]);
    node.poll_now().await.expect("poll");
    assert_eq!(handler_miss(&test, &node).await, "handler_failed");
    node.shutdown().await;

    // The node's own unsigned files are held to the same rule.
    let own = tempfile::tempdir().expect("tempdir");
    test.cp.0.lock().catalogue = None;
    let node = test.start(base_config(own.path(), &test.fleet)).await;
    assert_eq!(handler_miss(&test, &node).await, "handler_unavailable");
    node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_the_catalogue_names_is_never_replaced_by_a_local_file() {
    let test = Test::new();
    let personas = [(test.fleet.persona, persona(test.fleet.persona, "a"))];
    let v1 = release("1", &test.signer);
    test.publish(1, vec![test.decoy()], &personas, std::slice::from_ref(&v1));
    let manifest = v1.entry().manifest.sha256;
    test.cp.0.lock().objects.remove(&manifest);
    // The node has a local persona and a local bundle of the same names.
    let mut config = base_config(test.dir.path(), &test.fleet);
    config.catalog.require_bundle_signature = false;
    let node = test.start(config).await;

    assert!(favicon(&node, DECOY_IP).await.is_none());
    let report = test.report();
    assert_eq!(
        problem(&report, CatalogueItemKind::Release),
        Some(ContentFailure::Missing),
        "{report:?}"
    );
    assert_eq!(
        report.failed.first().map(|f| f.code),
        Some(DecoyFailureCode::ContentUnavailable),
        "{report:?}"
    );

    // The object appears: the next poll takes it and starts the decoy.
    test.cp
        .0
        .lock()
        .objects
        .insert(manifest, v1.files["manifest.yaml"].to_vec());
    // The release is signed by the test key, which this configuration does not pin, and it
    // does not require a signature: it loads.
    let report = node.poll_now().await.expect("poll").expect("applied");
    assert_eq!(report.added.len(), 1, "{report:?}");
    let report = test.report();
    assert_eq!(
        report.releases.first().map(|r| r.source),
        Some(ContentSource::Delivered),
        "{report:?}"
    );
    node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_damaged_store_is_not_served() {
    let test = Test::new();
    let persona = persona(test.fleet.persona, "a");
    test.publish(
        1,
        vec![test.decoy()],
        &[(test.fleet.persona, persona.clone())],
        &[release("1", &test.signer)],
    );
    let node = test.start(test.config()).await;
    node.shutdown().await;

    let stored = test
        .delivery_dir()
        .join("objects")
        .join(Sha256Digest::of(&persona).to_hex());
    // As long, and still a persona: only its hash says it is not the one.
    let text = std::fs::read_to_string(&stored).expect("stored persona");
    let damaged = text.replace("\"revision\":\"a\"", "\"revision\":\"z\"");
    assert_ne!(damaged, text);
    std::fs::write(&stored, damaged).expect("damage");
    test.down(true);
    let node = test.start(test.config()).await;
    assert!(favicon(&node, DECOY_IP).await.is_none());
    let report = node.report().expect("report");
    assert_eq!(report.failed.len(), 1, "{report:?}");
    node.shutdown().await;
}

/// A disk that fills up.
#[derive(Default)]
struct Filling {
    objects: AtomicBool,
    everything: AtomicBool,
}

impl Storage for Filling {
    fn write(&self, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        let object = path.parent().and_then(|p| p.file_name()) == Some("objects".as_ref());
        if self.everything.load(Ordering::SeqCst) || (object && self.objects.load(Ordering::SeqCst))
        {
            return Err(std::io::ErrorKind::StorageFull.into());
        }
        DiskStorage.write(path, bytes)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_disk_keeps_the_version_held() {
    let test = Test::new();
    let personas = [(test.fleet.persona, persona(test.fleet.persona, "a"))];
    let v1 = release("1", &test.signer);
    let v2 = release("2", &test.signer);
    let config = test.config();
    let state = config.node.state_dir.clone().expect("state dir");
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let catalog = Arc::new(
        Catalog::new(config.catalog.clone(), Some(state.clone()), env.clone()).expect("catalog"),
    );
    let mut keys = TrustedKeys::new();
    keys.insert_hex(test.fleet.key_id.clone(), &test.fleet.public_hex())
        .expect("key");
    let disk = Arc::new(Filling::default());
    let delivery = Delivery::new(
        Arc::new(test.cp.clone()),
        catalog.clone(),
        keys,
        &state,
        env,
    )
    .with_storage(disk.clone());
    let wanted = Wanted::of(&[test.decoy()]);

    test.publish(1, vec![test.decoy()], &personas, std::slice::from_ref(&v1));
    assert!(delivery.sync(&wanted).await);
    let held = || {
        catalog
            .bundle(&profile())
            .expect("held")
            .digest()
            .to_owned()
    };
    assert_eq!(held(), v1.digest().to_hex());

    // The new release does not fit.
    disk.objects.store(true, Ordering::SeqCst);
    test.publish(2, vec![test.decoy()], &personas, std::slice::from_ref(&v2));
    assert!(!delivery.sync(&wanted).await);
    assert_eq!(held(), v1.digest().to_hex());
    let status = delivery.status().await;
    assert_eq!(status.generation, Some(2));
    assert_eq!(
        status.problems.first().map(|p| p.code),
        Some(ContentFailure::Storage)
    );

    // Not even the next catalogue.
    disk.everything.store(true, Ordering::SeqCst);
    test.publish(3, vec![test.decoy()], &personas, std::slice::from_ref(&v2));
    assert!(!delivery.sync(&wanted).await);
    let status = delivery.status().await;
    assert_eq!(status.generation, Some(2), "{status:?}");
    assert_eq!(
        status.problems.first().map(|p| (p.kind, p.code)),
        Some((CatalogueItemKind::Catalogue, ContentFailure::Storage))
    );
    assert_eq!(held(), v1.digest().to_hex());

    // Room again.
    disk.objects.store(false, Ordering::SeqCst);
    disk.everything.store(false, Ordering::SeqCst);
    assert!(delivery.sync(&wanted).await);
    assert_eq!(held(), v2.digest().to_hex());
    assert_eq!(delivery.status().await.problems, vec![]);
}

/// A small generated world with the slug `id`, frozen: its canonical bytes.
fn frozen_world(id: &str) -> Vec<u8> {
    let spec = rsh_world::WorldSpec::new(
        id,
        "retail",
        "gb",
        20,
        Timestamp::from_unix_seconds(1_795_253_400).expect("time"),
    );
    let packs = rsh_world::Packs::builtin().expect("packs");
    let world =
        rsh_world::generate(7, &spec, &packs, &rsh_world::Catalog::default()).expect("a world");
    rsh_world::freeze(&world).expect("frozen").canonical
}

fn world_entry(id: &str, bytes: &[u8]) -> WorldEntry {
    let object = ObjectRef::of(bytes);
    WorldEntry {
        id: id.into(),
        sha256: object.sha256,
        size: object.size,
    }
}

/// The persona of [`persona`], taking content from the world `world`.
fn persona_of_world(id: PersonaId, world: &str) -> Vec<u8> {
    let mut p: Persona = serde_json::from_slice(&persona(id, "a")).expect("persona");
    p.content_roots = vec![rsh_core::persona::ContentRoot {
        name: "share".into(),
        source: format!("world:{world}/file_trees/all"),
        mount: None,
    }];
    serde_json::to_vec(&p).expect("json")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_world_a_persona_takes_content_from_is_delivered_and_checked() {
    let test = Test::new();
    let v1 = release("1", &test.signer);
    let personas = [(
        test.fleet.persona,
        persona_of_world(test.fleet.persona, "acme"),
    )];
    let config = test.config();
    let state = config.node.state_dir.clone().expect("state dir");
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let catalog = Arc::new(
        Catalog::new(config.catalog.clone(), Some(state.clone()), env.clone()).expect("catalog"),
    );
    let mut keys = TrustedKeys::new();
    keys.insert_hex(test.fleet.key_id.clone(), &test.fleet.public_hex())
        .expect("key");
    let delivery = Delivery::new(
        Arc::new(test.cp.clone()),
        catalog.clone(),
        keys.clone(),
        &state,
        env.clone(),
    );
    let wanted = Wanted::of(&[test.decoy()]);

    let acme = frozen_world("acme");
    let other = frozen_world("other");
    // A world no wanted persona names is listed too, and left alone.
    test.cp.0.lock().worlds = vec![
        ("acme".into(), world_entry("acme", &acme), acme.clone()),
        ("other".into(), world_entry("other", &other), other.clone()),
    ];
    test.publish(1, vec![test.decoy()], &personas, std::slice::from_ref(&v1));
    assert!(delivery.sync(&wanted).await);
    assert_eq!(delivery.status().await.problems, vec![]);
    let held = catalog.world("acme").expect("the world");
    assert_eq!(held.meta.id, "acme");
    assert!(catalog.world("other").is_none());

    // A restart without the control plane reads the stored copy.
    test.down(true);
    let again = Arc::new(
        Catalog::new(config.catalog.clone(), Some(state.clone()), env.clone()).expect("catalog"),
    );
    Delivery::new(Arc::new(test.cp.clone()), again.clone(), keys, &state, env)
        .load_stored()
        .await;
    assert_eq!(again.world("acme").expect("stored").meta.id, "acme");
    test.down(false);

    // Bytes that are not what the hash names, and a world under another id, are refused:
    // the version held stays.
    let newer = frozen_world("acme-2");
    let mut tampered = newer.clone();
    tampered[0] ^= 1;
    for (generation, entry, bytes, expected) in [
        (
            2,
            world_entry("acme", &newer),
            tampered,
            ContentFailure::Mismatch,
        ),
        (
            3,
            world_entry("acme", &newer),
            newer.clone(),
            ContentFailure::Invalid,
        ),
    ] {
        test.cp.0.lock().worlds = vec![("acme".into(), entry, bytes)];
        test.publish(
            generation,
            vec![test.decoy()],
            &personas,
            std::slice::from_ref(&v1),
        );
        delivery.sync(&wanted).await;
        let status = delivery.status().await;
        assert_eq!(
            status.problems.first().map(|p| (p.kind, p.code)),
            Some((CatalogueItemKind::World, expected)),
            "{status:?}"
        );
        assert_eq!(catalog.world("acme").expect("kept").meta.id, "acme");
    }
    // Refused for what it is: not fetched again while the catalogue names it.
    let asked = test.cp.0.lock().asked.len();
    delivery.sync(&wanted).await;
    assert_eq!(test.cp.0.lock().asked.len(), asked);
    assert_eq!(delivery.status().await.problems.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_version_is_not_fetched_again_until_the_catalogue_names_another() {
    let test = Test::new();
    let forged = release("1", &ed25519_dalek::SigningKey::from_bytes(&[7; 32]));
    let personas = [(test.fleet.persona, b"{\"not\":\"a persona\"}".to_vec())];
    test.publish(
        1,
        vec![test.decoy()],
        &personas,
        std::slice::from_ref(&forged),
    );
    let node = test.start(test.config()).await;
    let asked = test.cp.0.lock().asked.len();
    assert!(asked > 0);
    // Neither at the next polls, nor when a new generation names the same entries.
    for generation in [1, 1, 2] {
        test.publish(
            generation,
            vec![test.decoy()],
            &personas,
            std::slice::from_ref(&forged),
        );
        let _ = node.poll_now().await.expect("poll");
    }
    assert_eq!(test.cp.0.lock().asked.len(), asked);
    let report = test.report();
    assert_eq!(
        (
            problem(&report, CatalogueItemKind::Persona),
            problem(&report, CatalogueItemKind::Release)
        ),
        (
            Some(ContentFailure::Invalid),
            Some(ContentFailure::BadSignature)
        ),
        "{report:?}"
    );

    // Another version under the same names is fetched and served.
    let personas = [(test.fleet.persona, persona(test.fleet.persona, "a"))];
    let signed = release("2", &test.signer);
    test.publish(
        3,
        vec![test.decoy()],
        &personas,
        std::slice::from_ref(&signed),
    );
    let _ = node.poll_now().await.expect("poll");
    assert_eq!(favicon(&node, DECOY_IP).await, Some(golden("favicon.http")));
    assert_eq!(test.report().problems, vec![]);
    node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_takes_only_the_documents_that_are_for_it() {
    let test = Test::new();
    let personas = [(test.fleet.persona, persona(test.fleet.persona, "a"))];
    let (v1, v2) = (release("1", &test.signer), release("2", &test.signer));
    let publish = |generation, state: Option<&str>, catalogue: Option<&str>, v: &Release| {
        test.cp.0.lock().audience = (state.map(str::to_owned), catalogue.map(str::to_owned));
        test.publish(
            generation,
            vec![test.decoy()],
            &personas,
            std::slice::from_ref(v),
        );
    };
    let running = || test.report().releases.first().map(|r| r.bundle_sha256);

    // A control plane that names no node is still obeyed, until it has named this one.
    publish(1, None, None, &v1);
    let node = test.start(test.config()).await;
    assert_eq!(node.generation(), Some(1));
    publish(2, Some(NODE), Some(NODE), &v1);
    let _ = node.poll_now().await.expect("its own");
    assert_eq!(node.generation(), Some(2));

    publish(3, Some("another-node"), Some(NODE), &v1);
    let refused = node.poll_now().await.expect_err("another node's state");
    assert!(refused.to_string().contains("another-node"), "{refused}");
    publish(4, None, Some(NODE), &v1);
    let refused = node.poll_now().await.expect_err("a state from before");
    assert!(refused.to_string().contains("does not name"), "{refused}");
    assert_eq!(node.generation(), Some(2));

    for (generation, catalogue) in [(5, Some("another-node")), (6, None)] {
        publish(generation, Some(NODE), catalogue, &v2);
        let _ = node.poll_now().await.expect("the state is its own");
        assert_eq!(node.generation(), Some(generation));
        let report = test.report();
        assert_eq!(
            problem(&report, CatalogueItemKind::Catalogue),
            Some(ContentFailure::Invalid),
            "{catalogue:?}: {report:?}"
        );
        assert_eq!(running(), Some(v1.digest()), "{catalogue:?}");
    }

    // What was stored remembers it across a restart.
    node.shutdown().await;
    publish(7, None, None, &v2);
    let node = test.start(test.config()).await;
    node.poll_now().await.expect_err("a state from before");
    assert_eq!(node.generation(), Some(6));
    publish(8, Some(NODE), None, &v2);
    let _ = node.poll_now().await.expect("the state is its own");
    assert_eq!(
        problem(&test.report(), CatalogueItemKind::Catalogue),
        Some(ContentFailure::Invalid)
    );
    assert_eq!(running(), Some(v1.digest()));
    node.shutdown().await;
}

/// What a node refuses, and what it applies but cannot store, reach its report from its own
/// poll loop; the write is tried again at every poll, and until it succeeds the node names the
/// generation a restart would find.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn the_poll_loop_says_what_it_refuses_and_stores_what_it_could_not() {
    use std::os::unix::fs::PermissionsExt as _;

    let test = Test::new();
    test.publish(1, vec![], &[], &[]);
    let mut config = test.config();
    config.desired_state.poll_interval_ms = 100;
    let node = test.start(config).await;

    let said = |generation: u64, problems: Vec<DocumentFailure>| {
        let cp = test.cp.clone();
        async move {
            let heard = async {
                loop {
                    let last = cp.0.lock().reports.last().cloned();
                    if last.as_ref().is_some_and(|r| {
                        r.desired_generation == Some(generation)
                            && r.desired_state_problems == problems
                    }) {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(20), heard)
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "not said: {generation} {problems:?}, last {:?}",
                        cp.0.lock().reports.last()
                    )
                });
        }
    };
    said(1, vec![]).await;

    // Signed by a key the node does not pin.
    let other = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
    let state = test.fleet.state(2, vec![]);
    let doc = state.sign(&other, &test.fleet.key_id).expect("sign");
    test.cp.0.lock().desired = serde_json::to_vec(&doc).expect("json");
    said(1, vec![DocumentFailure::BadSignature]).await;

    let state_dir = test.dir.path().join("state");
    let locked = std::fs::Permissions::from_mode(0o500);
    std::fs::set_permissions(&state_dir, locked).expect("lock");
    if std::fs::write(state_dir.join("probe"), b"x").is_ok() {
        eprintln!("skipped: permissions do not bind this user");
        node.shutdown().await;
        return;
    }
    test.publish(3, vec![], &[], &[]);
    said(1, vec![DocumentFailure::NotStored]).await;
    assert_eq!(node.generation(), Some(3));

    let open = std::fs::Permissions::from_mode(0o700);
    std::fs::set_permissions(&state_dir, open).expect("unlock");
    said(3, vec![]).await;
    node.shutdown().await;
}
