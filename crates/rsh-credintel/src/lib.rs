//! `rsh-credintel` — credential intelligence.
//!
//! Every login attempt against a decoy is evidence: of which accounts an attacker believes
//! exist, which passwords are in circulation, which leaked or planted credentials are being
//! used. This crate turns the stream of captured credentials (`rsh_base::CapturedCredential`)
//! into that intelligence, while treating the attempted passwords as the most sensitive
//! data in the platform (docs/05 §2.6, docs/07 §6, decision D7).
//!
//! * [`intake`] — one pass per attempt: keyed hash (HMAC-SHA-256 under a pepper), shape
//!   features, AEAD sealing (XChaCha20-Poly1305, record id in the associated data), then
//!   zeroisation. Records hold no clear secret.
//! * [`reveal`] — the only way back to clear text: policy check, audit record, then
//!   decryption. Crackable challenge–response exports go through the same gate.
//! * [`detect`] — brute force, spraying, stuffing (burst, low-and-slow, distributed),
//!   default credentials, reuse across decoys and products, shared word lists (MinHash).
//! * [`directory`] / [`names`] — attempted names normalised and classified against a
//!   caller-supplied directory snapshot (names only).
//! * [`honey`] — planted credentials: full and partial matches, watch list export.
//! * [`validity`] — the gate around a validity checker: off by default, approval, per-account
//!   caps that can never lock an account, global rate limit, audit.
//! * [`store`] — bounded aggregates (top user names and secrets per decoy, product, source,
//!   time bucket).
//! * [`engine`] — [`CredIntel`], wiring it all together.
//!
//! Clear secrets only ever live in [`SecretBytes`] / [`KeyMaterial`]: zeroised on drop,
//! redacted in `Debug` and `Display`, never `Serialize`.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod audit;
pub mod detect;
pub mod directory;
pub mod engine;
pub mod finding;
pub mod honey;
pub mod intake;
pub mod keys;
pub mod names;
pub mod observation;
pub mod reveal;
pub mod seal;
pub mod secret;
pub mod shape;
pub mod store;
pub mod timestamp;
pub mod validity;

pub use audit::{AuditAction, AuditError, AuditOutcome, AuditRecord, AuditSink, MemoryAuditSink};
pub use detect::snapshot::{NextKeysSnapshot, SnapshotError};
pub use detect::{
    AttemptConfig, DETECTOR_SNAPSHOT_VERSION, DedupEntrySnapshot, DefaultCredentialDescriptor,
    DefaultCredentialList, DetectionConfig, DetectorRestoreReport, DetectorSnapshot, DetectorStats,
    DistributedConfig, FiredSnapshot, KeyLaneSnapshot, PublicKeyConfig, RecentSnapshot,
    ReuseConfig, ReusePairSnapshot, ScopeSnapshot, SimilarityLink, SourceScopeSnapshot, Thresholds,
    WindowEventSnapshot, WindowSnapshot, WordlistConfig, WordlistSketchSnapshot,
};
pub use directory::{
    AccountFlags, DirectoryAccount, DirectoryError, DirectoryLimits, DirectoryMatch,
    DirectoryMatcher, DirectorySnapshot, MatchClass, MatchStrength, NameVariantRules, OrgNaming,
};
pub use engine::{
    CREDINTEL_SNAPSHOT_VERSION, CredIntel, CredIntelConfig, CredIntelRestoreReport,
    CredIntelSnapshot, Outcome,
};
pub use finding::{
    Entities, EvidenceRef, Finding, FindingDetail, FindingKind, FindingVariant, Severity,
    SeverityPolicy, Window,
};
pub use honey::{
    HoneyCredential, HoneyCredentialSpec, HoneyError, HoneyHit, HoneyMatchKind, HoneyRegistry,
    WatchEntry,
};
pub use intake::{IntakeError, IntakeLimits, PepperRotation, Protector, RECORD_SCHEMA_VERSION};
pub use keys::{InMemoryKeyProvider, KeyError, KeyId, KeyProvider, KeyedHash, secret_hash_with};
pub use names::{NameForm, NormalizedName, normalize};
pub use observation::{
    AltHashes, CredentialRecord, Observation, ObservationContext, ProtectedSecret, RawText,
    RecordId, SecretKind, SourceClass,
};
pub use reveal::{
    Authorization, CrackableExport, Denial, ExportSkip, ExternalAuthorization, OpenerConfig,
    Requester, RevealAction, RevealError, RevealPolicy, RevealReason, Revealed, RevealedSecret,
    Revealer, RoleGrantPolicy, SealOpener, StoredSeal,
};
pub use seal::{CryptoError, SealedSecret, reencrypt};
pub use secret::{KeyMaterial, SecretBytes};
pub use shape::{
    CasePattern, CharClasses, KeyboardLayout, KeyboardWalk, LabelledTerm, ShapeConfig,
    ShapeFeatures,
};
pub use store::{
    AggregateSnapshot, AggregateView, BucketSnapshot, CredStore, Dimension, InMemoryCredStore,
    STORE_SNAPSHOT_VERSION, StoreError, StoreLimits, StoreRestoreReport, StoreSnapshot, StoreStats,
    TopEntry,
};
pub use timestamp::Timestamp;
pub use validity::{
    Approval, CheckBudget, CheckerError, MockValidityChecker, Validity, ValidityChecker,
    ValidityConfig, ValidityError, ValidityGate, ValidityResult,
};
