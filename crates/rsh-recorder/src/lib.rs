//! `rsh-recorder` — records everything that happens on a decoy connection, in a form an
//! analyst can open in standard tools and that holds up as evidence.
//!
//! * [`RecordingIo`] wraps any [`rsh_base::Io`] transparently and records every chunk read or
//!   written, with monotonic and wall-clock timestamps, and how the stream ended.
//! * [`pcapng`] and [`synth`] turn recordings into PCAPNG files: raw packets as supplied, or a
//!   well-formed TCP/UDP conversation synthesised from the byte streams (handshake, MSS
//!   segmentation, correct sequence/acknowledgement numbers and checksums, FIN or RST), with
//!   the TLS key log embedded as a Decryption Secrets Block.
//! * Layered capture: a TLS connection records its wire stream and, through
//!   [`RecordingTlsUpgrader`], its clear-text stream, linked by stream id.
//! * Bodies and files are stored by SHA-256 through an [`ObjectSink`] ([`MemorySink`],
//!   [`DirSink`]), deduplicated, streamed in bounded memory.
//! * Each session ends with a [`SessionManifest`] listing every artifact with digest, size and
//!   time range, sealed with Ed25519 over a canonical serialisation, and chained per decoy.
//! * [`RecorderEvent`]s report capture start and finish, stored artifacts, limits and storage
//!   failures; the [`FailurePolicy`] decides whether a storage failure stops the session.
//! * Long sessions can spill: captures are written to the sink while the session runs
//!   ([`SpillConfig`], [`SessionHandle::spill`]), so memory stays bounded.
//! * [`checkpoint`] keeps chain heads outside the object store with a write-ahead entry per
//!   manifest, so a crash between storing a manifest and saving its head is repaired at
//!   start-up ([`recover_chain`]) instead of producing a reused sequence number.
//!
//! The crate never binds sockets, never reads the attacker's bytes as anything but data, and
//! takes time and randomness only from [`rsh_base::Env`].
#![forbid(unsafe_code)]

pub mod checkpoint;
pub mod config;
pub mod events;
pub mod inflate;
pub mod io;
pub mod manifest;
pub mod packet;
pub mod pcapng;
pub mod refs;
pub mod session;
pub mod sink;
pub mod stamp;
pub mod synth;
pub mod tls;
pub mod transcript;
pub mod verify;

pub use checkpoint::{
    ChainCheckpoint, CheckpointClaim, CheckpointStore, FileCheckpointStore, MAX_CHAIN_WALK,
    MAX_RECORDED_HEADS, MemoryCheckpointStore, RecoveryReport, recover_chain, recover_chain_within,
};
pub use config::{
    CloseAction, FailurePolicy, RecorderConfig, RecordingLimits, SpillConfig, SynthesisConfig,
};
pub use events::{FailureAction, MemoryObserver, NullObserver, RecorderEvent, RecorderObserver};
pub use inflate::{InflateConfig, InflateFormat, InflateOutcome, InflateRecord};
pub use io::{RecordingIo, StreamHandle};
pub use manifest::{
    ArtifactEntry, ArtifactKind, BodyRole, CaptureSource, ChainError, ChainHead, ChainLink,
    LimitKind, ManifestChain, ManifestSigner, PendingBodyRecord, RecoveredChain, SessionEndReason,
    SessionManifest, TrustedKey, VerifyError, manifest_sha256, to_canonical_json, verify_chain,
    verify_chain_recovering, verify_manifest, verify_manifest_json,
};
pub use refs::{
    MAX_MANIFEST_ARTIFACTS, MAX_MANIFEST_BYTES, ManifestRefs, RefsError, manifest_refs,
};
pub use session::{
    BodyMeta, BodyWriter, FinishedSession, Recorder, RecorderError, SessionHandle, SessionRecorder,
    StopSignal,
};
pub use sink::{
    DirSink, MemorySink, ObjectSink, ObjectSource, ObjectUpload, ObjectWriter, Sha256Digest,
    StorageError, StoredObject,
};
pub use stamp::{Stamp, WallTime};
pub use tls::RecordingTlsUpgrader;
pub use transcript::{
    Direction, Initiator, Layer, StreamEnd, StreamId, StreamRecord, StreamSpec, TerminationKind,
    Transcript, TranscriptItem,
};
pub use verify::{ArtifactCheck, ArtifactStatus, verify_artifacts};
