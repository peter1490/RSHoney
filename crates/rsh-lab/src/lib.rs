//! `rsh-lab` — Golden Lab tooling for RSHoney (docs/03-fidelity-engine.md §4, §5, §10, §11).
//!
//! It makes "byte-identical" measurable:
//!
//! * [`corpus`] loads and lints probe sets (`lab/corpus/<set>/*.yaml`, format in
//!   `lab/corpus/FORMAT.md`); [`target`] loads reference and candidate definitions;
//! * [`capture`] runs probes against a target over TCP, TLS or UDP, N times, under a labelled
//!   condition, and stores every chunk with timestamps in a capture directory;
//! * [`analysis`] segments responses (HTTP-aware), aligns them across runs and classifies every
//!   varying field (time, random, counter, persona, client, state, length…); unclassified
//!   variability fails the analysis. Its JSON output is the input of the profile compiler;
//! * [`differ`] compares a candidate's captures with the reference model, field by field, plus a
//!   timing test per route class; [`score`] turns that into a fidelity score and gate result;
//! * [`tools`] runs external scanners in containers against both targets and compares their
//!   normalised verdicts;
//! * [`compiler`] turns an analysis and its captures into an `rsh-profile` bundle with a
//!   provenance sidecar, validates generalisations through the real runtime, and gates the
//!   result over TCP through the real HTTP engine ([`replica`]); it also learns new captures
//!   into a bundle and classifies drift;
//! * [`runner`] is the worker (`rsh-lab serve`) that does the control plane's lab jobs: replays
//!   of misses and sessions, scores and drift checks.
#![forbid(unsafe_code)]

pub mod align;
pub mod analysis;
pub mod capture;
pub mod compiler;
pub mod corpus;
pub mod detectors;
pub mod detectors_checks;
pub mod detectors_net;
pub mod differ;
pub mod error;
pub mod escape;
pub mod fingerprints;
pub mod isolation;
pub mod misses;
pub mod pcap;
pub mod placeholder;
pub mod recognise;
pub mod reference;
pub mod replica;
pub mod report;
pub mod runner;
pub mod score;
pub mod segment;
pub mod stats;
pub mod target;
pub mod template;
pub mod tlsref;
pub mod tools;
pub mod util;
pub mod wire;

pub use error::LabError;
