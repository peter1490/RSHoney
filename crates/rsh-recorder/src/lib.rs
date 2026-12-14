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
//!
//! The crate never binds sockets, never reads the attacker's bytes as anything but data, and
//! takes time and randomness only from [`rsh_base::Env`].
#![forbid(unsafe_code)]

pub mod config;
pub mod events;
pub mod io;
pub mod manifest;
pub mod packet;
pub mod pcapng;
pub mod session;
pub mod sink;
pub mod stamp;
pub mod synth;
pub mod tls;
pub mod transcript;
pub mod verify;

pub use config::{CloseAction, FailurePolicy, RecorderConfig, RecordingLimits, SynthesisConfig};
pub use events::{FailureAction, MemoryObserver, NullObserver, RecorderEvent, RecorderObserver};
pub use io::{RecordingIo, StreamHandle};
pub use manifest::{
    ArtifactEntry, ArtifactKind, BodyRole, CaptureSource, ChainError, ChainHead, ChainLink,
    LimitKind, ManifestChain, ManifestSigner, SessionEndReason, SessionManifest, TrustedKey,
    VerifyError, manifest_sha256, to_canonical_json, verify_chain, verify_manifest,
    verify_manifest_json,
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
