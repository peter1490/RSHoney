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
//!   normalised verdicts.
#![forbid(unsafe_code)]

pub mod align;
pub mod analysis;
pub mod capture;
pub mod corpus;
pub mod differ;
pub mod error;
pub mod escape;
pub mod placeholder;
pub mod recognise;
pub mod report;
pub mod score;
pub mod segment;
pub mod stats;
pub mod target;
pub mod template;
pub mod tools;
pub mod util;

pub use error::LabError;
