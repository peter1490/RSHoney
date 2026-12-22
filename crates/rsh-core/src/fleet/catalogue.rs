//! The node catalogue: the second signed document beside the desired state, naming by content
//! hash the personas, profile releases and worlds that the desired state refers to. Farm nodes
//! pull it, then pull the content it names. See the crate README for the wire format and the
//! refusal rules.
//!
//! [`NodeReport`] is what a node sends back: the release each decoy runs and what it could not
//! get. It holds codes, ids and hashes only, so no content can leak into it.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::Decoy;
use super::signing::{
    DEFAULT_MAX_PAYLOAD, SignedDocument, SigningError, SigningKey, TrustedKeys, sign,
};
use crate::digest::Sha256Digest;
use crate::ids::{DecoyId, PersonaId};
use crate::macros::closed_enum;
use crate::profile_ref::ProfileRef;
use crate::timestamp::Timestamp;

/// Kind of a signed [`NodeCatalogue`].
pub const CATALOGUE_KIND: &str = "rshoney.node-catalogue.v1";
/// Default upper bound on a signed catalogue payload, in bytes.
pub const DEFAULT_MAX_CATALOGUE_PAYLOAD: usize = DEFAULT_MAX_PAYLOAD;
/// Most entries of one kind in a catalogue.
pub const MAX_ENTRIES: usize = 4096;
/// Largest persona object.
pub const MAX_PERSONA_BYTES: u64 = 1 << 20;
/// Largest bundle manifest object.
pub const MAX_MANIFEST_BYTES: u64 = 4 << 20;
/// Largest bundle signature object.
pub const MAX_SIGNATURE_BYTES: u64 = 64 << 10;
/// Largest world object.
pub const MAX_WORLD_BYTES: u64 = 64 << 20;
/// Longest world id.
pub const MAX_WORLD_ID_BYTES: usize = 128;
/// Most entries of one list in a [`NodeReport`].
pub const MAX_REPORT_ENTRIES: usize = 4096;
/// Most [`NodeReport::desired_state_problems`].
pub const MAX_DOCUMENT_PROBLEMS: usize = 8;

/// The decoy label that pins a decoy to one farm node.
pub const FARM_NODE_LABEL: &str = "rsh.farm-node";

/// Whether farm node `node` may be given `decoy`: any decoy that no [`FARM_NODE_LABEL`]
/// label gives to another node. The control plane sends a node only these, with their
/// content.
pub fn on_farm_node(decoy: &Decoy, node: &str) -> bool {
    decoy
        .labels
        .get(FARM_NODE_LABEL)
        .is_none_or(|label| label == node)
}

/// Why a catalogue or a report is refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CatalogueError {
    /// The signature, kind, key or payload of the document.
    #[error(transparent)]
    Signing(#[from] SigningError),
    /// An authentic payload that breaks a rule.
    #[error("invalid: {0}")]
    Invalid(&'static str),
}

/// An object named by its content.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectRef {
    /// SHA-256 of the bytes.
    pub sha256: Sha256Digest,
    /// Size in bytes.
    pub size: u64,
}

impl ObjectRef {
    /// The reference of `bytes`.
    pub fn of(bytes: &[u8]) -> Self {
        Self {
            sha256: Sha256Digest::of(bytes),
            size: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        }
    }

    /// Whether `bytes` are the object.
    pub fn matches(&self, bytes: &[u8]) -> bool {
        u64::try_from(bytes.len()).ok() == Some(self.size) && Sha256Digest::of(bytes) == self.sha256
    }
}

/// A persona, as compact JSON.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonaEntry {
    /// The persona.
    pub id: PersonaId,
    /// SHA-256 of the JSON.
    pub sha256: Sha256Digest,
    /// Size of the JSON.
    pub size: u64,
}

impl PersonaEntry {
    /// The object holding the persona.
    pub fn object(&self) -> ObjectRef {
        ObjectRef {
            sha256: self.sha256,
            size: self.size,
        }
    }
}

/// A profile release: the bundle's manifest, and its signature when it has one. The other files
/// are the ones the manifest lists.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseEntry {
    /// Profile at a version.
    pub profile: ProfileRef,
    /// `manifest.yaml`. Its hash is the bundle's identity.
    pub manifest: ObjectRef,
    /// `signature.yaml`, absent for an unsigned bundle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<ObjectRef>,
}

/// The world id of a `world:<id>/…` persona content root.
#[must_use]
pub fn world_of(source: &str) -> Option<&str> {
    source
        .strip_prefix("world:")?
        .split_once('/')
        .map(|(id, _)| id)
        .filter(|id| !id.is_empty())
}

/// A frozen world file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorldEntry {
    /// World id, as in a `world:<id>/…` content root.
    pub id: String,
    /// SHA-256 of the file.
    pub sha256: Sha256Digest,
    /// Size of the file.
    pub size: u64,
}

impl WorldEntry {
    /// The object holding the world.
    pub fn object(&self) -> ObjectRef {
        ObjectRef {
            sha256: self.sha256,
            size: self.size,
        }
    }
}

/// What the desired state of the same generation refers to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeCatalogue {
    /// Generation of the desired state published with it.
    pub generation: u64,
    /// Signing time.
    pub issued_at: Timestamp,
    /// Personas.
    #[serde(default)]
    pub personas: Vec<PersonaEntry>,
    /// Profile releases.
    #[serde(default)]
    pub releases: Vec<ReleaseEntry>,
    /// Worlds.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub worlds: Vec<WorldEntry>,
    /// The farm node this catalogue is for, as [`super::DesiredState::audience`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
}

fn world_id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_WORLD_ID_BYTES
        && id.bytes().all(|b| b.is_ascii_graphic() && b != b'/')
}

impl NodeCatalogue {
    /// An empty catalogue of `generation`.
    pub fn empty(generation: u64, issued_at: Timestamp) -> Self {
        Self {
            generation,
            issued_at,
            personas: Vec::new(),
            releases: Vec::new(),
            worlds: Vec::new(),
            audience: None,
        }
    }

    /// Signs this catalogue.
    pub fn sign(&self, key: &SigningKey, key_id: &str) -> Result<SignedDocument, SigningError> {
        sign(self, CATALOGUE_KIND, key, key_id)
    }

    /// Verifies the signature, parses, then checks the entries ([`Self::check`]).
    pub fn verify(
        doc: &SignedDocument,
        trusted: &TrustedKeys,
        max_payload: usize,
    ) -> Result<Self, CatalogueError> {
        let c: Self = doc.verify(CATALOGUE_KIND, trusted, max_payload)?;
        c.check()?;
        Ok(c)
    }

    /// Refuses duplicates, more than [`MAX_ENTRIES`] of a kind and sizes over their limits.
    pub fn check(&self) -> Result<(), CatalogueError> {
        use CatalogueError::Invalid;
        if self.personas.len() > MAX_ENTRIES
            || self.releases.len() > MAX_ENTRIES
            || self.worlds.len() > MAX_ENTRIES
        {
            return Err(Invalid("too many entries"));
        }
        let mut personas = BTreeSet::new();
        for p in &self.personas {
            if p.size > MAX_PERSONA_BYTES {
                return Err(Invalid("a persona is over its size limit"));
            }
            if !personas.insert(p.id) {
                return Err(Invalid("a persona is named twice"));
            }
        }
        let mut releases = BTreeSet::new();
        for r in &self.releases {
            if r.manifest.size > MAX_MANIFEST_BYTES {
                return Err(Invalid("a manifest is over its size limit"));
            }
            if r.signature.is_some_and(|s| s.size > MAX_SIGNATURE_BYTES) {
                return Err(Invalid("a signature is over its size limit"));
            }
            if !releases.insert(&r.profile) {
                return Err(Invalid("a release is named twice"));
            }
        }
        let mut worlds = BTreeSet::new();
        for w in &self.worlds {
            if !world_id_ok(&w.id) {
                return Err(Invalid("a world id is empty, too long or not plain"));
            }
            if w.size > MAX_WORLD_BYTES {
                return Err(Invalid("a world is over its size limit"));
            }
            if !worlds.insert(w.id.as_str()) {
                return Err(Invalid("a world is named twice"));
            }
        }
        Ok(())
    }

    /// The entry of persona `id`.
    pub fn persona(&self, id: PersonaId) -> Option<&PersonaEntry> {
        self.personas.iter().find(|p| p.id == id)
    }

    /// The entry of release `profile`.
    pub fn release(&self, profile: &ProfileRef) -> Option<&ReleaseEntry> {
        self.releases.iter().find(|r| &r.profile == profile)
    }

    /// The entry of world `id`.
    pub fn world(&self, id: &str) -> Option<&WorldEntry> {
        self.worlds.iter().find(|w| w.id == id)
    }
}

closed_enum! {
    /// Where a node got a release from.
    pub enum ContentSource {
        /// From the control plane, through the signed catalogue.
        Delivered => "delivered",
        /// From a file on the node.
        Local => "local",
    }
}

closed_enum! {
    /// A kind of delivered content.
    pub enum CatalogueItemKind {
        /// The catalogue itself.
        Catalogue => "catalogue",
        /// A persona.
        Persona => "persona",
        /// A profile release.
        Release => "release",
        /// A world.
        World => "world",
    }
}

closed_enum! {
    /// Why a node does not hold content it was told about.
    pub enum ContentFailure {
        /// The control plane did not answer.
        Unreachable => "unreachable",
        /// The control plane does not have the object.
        Missing => "missing",
        /// The bytes are not the ones named.
        Mismatch => "mismatch",
        /// A required signature is absent.
        Unsigned => "unsigned",
        /// The signature does not verify.
        BadSignature => "bad_signature",
        /// Refused by the checks a local file passes.
        Invalid => "invalid",
        /// Over a size limit.
        TooLarge => "too_large",
        /// Older than what the node accepted before.
        Outdated => "outdated",
        /// The node could not write it.
        Storage => "storage",
    }
}

closed_enum! {
    /// Why a decoy of the node is not built from the published state.
    pub enum DecoyFailureCode {
        /// A persona or release it needs is not on the node.
        ContentUnavailable => "content_unavailable",
        /// Building it failed (see the node's log).
        BuildFailed => "build_failed",
    }
}

closed_enum! {
    /// Why a node does not take, or could not keep, the desired state it was given.
    pub enum DocumentFailure {
        /// It names another node: `node.name` is not the name of this node in the control
        /// plane.
        WrongNode => "wrong_node",
        /// It names no node, and an earlier one did.
        Unnamed => "unnamed",
        /// Its signature does not verify under a key the node pins.
        BadSignature => "bad_signature",
        /// Not a signed desired state this node can read (a newer control plane).
        Unreadable => "unreadable",
        /// Older than the one the node applied.
        Outdated => "outdated",
        /// Over the node's size limit.
        TooLarge => "too_large",
        /// Applied, but not written to disk: a restart would not know it.
        NotStored => "not_stored",
    }
}

/// One release the node runs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ReleaseInUse {
    /// Profile at a version.
    pub profile: ProfileRef,
    /// SHA-256 of the manifest of the bundle in use.
    pub bundle_sha256: Sha256Digest,
    /// Where it came from.
    pub source: ContentSource,
    /// The decoys that run it.
    pub decoys: Vec<DecoyId>,
}

/// Content the node was told about and does not hold.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ContentProblem {
    /// Kind of content.
    pub kind: CatalogueItemKind,
    /// Persona id, profile reference or world id; empty for the catalogue.
    pub name: String,
    /// What happened.
    pub code: ContentFailure,
}

/// A decoy the node could not build as published.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DecoyFailure {
    /// The decoy.
    pub decoy: DecoyId,
    /// What happened.
    pub code: DecoyFailureCode,
}

/// What a node says it runs. It says it applies only what a restart would still know.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct NodeReport {
    /// Generation of the desired state applied and kept: a node with a state directory names
    /// the newest one written there, not one it could not write.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desired_generation: Option<u64>,
    /// Generation of the catalogue held.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalogue_generation: Option<u64>,
    /// Releases in use.
    #[serde(default)]
    pub releases: Vec<ReleaseInUse>,
    /// Content the node does not hold.
    #[serde(default)]
    pub problems: Vec<ContentProblem>,
    /// Decoys not built as published.
    #[serde(default)]
    pub failed: Vec<DecoyFailure>,
    /// The node serves only decoys labelled for it: an unlabelled one is not missing here.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub labelled_only: bool,
    /// The node takes no personas or releases from the control plane: it holds no catalogue.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub local_content: bool,
    /// Why the node does not apply, or could not keep, the desired state it was given.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub desired_state_problems: Vec<DocumentFailure>,
}

impl NodeReport {
    /// Refuses lists over [`MAX_REPORT_ENTRIES`] and over-long names.
    pub fn check(&self) -> Result<(), CatalogueError> {
        let too_long = self.releases.len() > MAX_REPORT_ENTRIES
            || self.problems.len() > MAX_REPORT_ENTRIES
            || self.failed.len() > MAX_REPORT_ENTRIES
            || self.desired_state_problems.len() > MAX_DOCUMENT_PROBLEMS
            || self
                .releases
                .iter()
                .any(|r| r.decoys.len() > MAX_REPORT_ENTRIES);
        if too_long {
            return Err(CatalogueError::Invalid("too many entries"));
        }
        if self.problems.iter().any(|p| {
            p.name.len() > 2 * MAX_WORLD_ID_BYTES + 1
                || !p.name.bytes().all(|b| b.is_ascii_graphic())
        }) {
            return Err(CatalogueError::Invalid("a name is too long or not plain"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rsh_base::TestEnv;

    use super::*;
    use crate::fleet::DesiredState;
    use crate::fleet::signing::{DESIRED_STATE_KIND, generate_signing_key, key_id_for};

    fn keys(env: &TestEnv) -> (SigningKey, String, TrustedKeys) {
        let key = generate_signing_key(env);
        let id = key_id_for(&key.verifying_key());
        let mut trusted = TrustedKeys::new();
        trusted.insert(id.clone(), key.verifying_key());
        (key, id, trusted)
    }

    fn sample(env: &TestEnv) -> NodeCatalogue {
        NodeCatalogue {
            personas: vec![PersonaEntry {
                id: PersonaId::generate(env),
                sha256: Sha256Digest::of(b"persona"),
                size: 7,
            }],
            releases: vec![ReleaseEntry {
                profile: "nginx-1.30.9@1.30.9".parse().expect("ref"),
                manifest: ObjectRef::of(b"manifest"),
                signature: None,
            }],
            ..NodeCatalogue::empty(3, Timestamp::now(env))
        }
    }

    #[test]
    fn a_content_root_names_its_world() {
        assert_eq!(world_of("world:acme/file_trees/all"), Some("acme"));
        for other in ["world:acme", "world:/x", "file:acme/x", ""] {
            assert_eq!(world_of(other), None, "{other}");
        }
    }

    #[test]
    fn signed_catalogue_round_trips() {
        let env = TestEnv::new(1_772_366_400, 1);
        let (key, id, trusted) = keys(&env);
        let c = sample(&env);
        let doc = c.sign(&key, &id).expect("sign");
        assert_eq!(doc.kind, CATALOGUE_KIND);
        let back =
            NodeCatalogue::verify(&doc, &trusted, DEFAULT_MAX_CATALOGUE_PAYLOAD).expect("verifies");
        assert_eq!(back, c);
        assert!(back.persona(c.personas[0].id).is_some());
        assert!(back.release(&c.releases[0].profile).is_some());
        assert!(back.releases[0].manifest.matches(b"manifest"));
        assert!(!back.releases[0].manifest.matches(b"manifesu"));
    }

    #[test]
    fn a_desired_state_is_not_a_catalogue_and_the_reverse() {
        let env = TestEnv::new(1_772_366_400, 1);
        let (key, id, trusted) = keys(&env);
        let doc = sample(&env).sign(&key, &id).expect("sign");
        assert!(
            doc.verify::<DesiredState>(DESIRED_STATE_KIND, &trusted, 1 << 20)
                .is_err()
        );
        let mut relabelled = doc.clone();
        relabelled.kind = DESIRED_STATE_KIND.to_owned();
        assert_eq!(
            relabelled
                .verify::<NodeCatalogue>(DESIRED_STATE_KIND, &trusted, 1 << 20)
                .unwrap_err(),
            SigningError::BadSignature
        );
    }

    #[test]
    fn tampering_unknown_keys_and_oversize_are_refused() {
        let env = TestEnv::new(1_772_366_400, 1);
        let (key, id, trusted) = keys(&env);
        let doc = sample(&env).sign(&key, &id).expect("sign");
        let mut tampered = doc.clone();
        tampered.payload = tampered
            .payload
            .replace("\"generation\":3", "\"generation\":4");
        assert_eq!(
            NodeCatalogue::verify(&tampered, &trusted, 1 << 20).unwrap_err(),
            CatalogueError::Signing(SigningError::BadSignature)
        );
        let (_, _, others) = keys(&TestEnv::new(1_772_366_400, 2));
        assert!(matches!(
            NodeCatalogue::verify(&doc, &others, 1 << 20),
            Err(CatalogueError::Signing(SigningError::UnknownKey(_)))
        ));
        assert!(matches!(
            NodeCatalogue::verify(&doc, &trusted, 16),
            Err(CatalogueError::Signing(SigningError::TooLarge { .. }))
        ));
    }

    #[test]
    fn unknown_fields_duplicates_and_limits_are_refused() {
        let env = TestEnv::new(1_772_366_400, 1);
        let (key, id, trusted) = keys(&env);
        let verify = |payload: serde_json::Value| {
            let doc = sign(&payload, CATALOGUE_KIND, &key, &id).expect("sign");
            NodeCatalogue::verify(&doc, &trusted, 1 << 20)
        };
        let good = serde_json::to_value(sample(&env)).expect("json");
        assert!(verify(good.clone()).is_ok());

        let mut unknown = good.clone();
        unknown["extra"] = serde_json::json!(1);
        assert!(matches!(
            verify(unknown),
            Err(CatalogueError::Signing(SigningError::Payload(_)))
        ));

        let mut twice = sample(&env);
        twice.personas.push(twice.personas[0].clone());
        assert!(matches!(
            verify(serde_json::to_value(&twice).expect("json")),
            Err(CatalogueError::Invalid(_))
        ));

        let mut twice = sample(&env);
        twice.releases.push(twice.releases[0].clone());
        assert!(matches!(
            verify(serde_json::to_value(&twice).expect("json")),
            Err(CatalogueError::Invalid(_))
        ));

        let mut big = sample(&env);
        big.personas[0].size = MAX_PERSONA_BYTES + 1;
        assert!(big.check().is_err());
        let mut big = sample(&env);
        big.releases[0].signature = Some(ObjectRef {
            sha256: Sha256Digest::of(b"x"),
            size: MAX_SIGNATURE_BYTES + 1,
        });
        assert!(big.check().is_err());

        let mut bad_world = sample(&env);
        bad_world.worlds.push(WorldEntry {
            id: "../etc".to_owned(),
            sha256: Sha256Digest::of(b"w"),
            size: 1,
        });
        assert!(bad_world.check().is_err());

        let mut bad_hash = good.clone();
        bad_hash["personas"][0]["sha256"] = serde_json::json!("ABC");
        assert!(verify(bad_hash).is_err());
    }

    #[test]
    fn report_bounds() {
        let mut report = NodeReport::default();
        assert!(report.check().is_ok());
        report.problems.push(ContentProblem {
            kind: CatalogueItemKind::Release,
            name: "nginx-1.30.9@1.30.9".into(),
            code: ContentFailure::BadSignature,
        });
        assert!(report.check().is_ok());
        report.problems[0].name = "a b".into();
        assert!(report.check().is_err());
        report.problems[0].name = "x".repeat(1000);
        assert!(report.check().is_err());
    }
}
