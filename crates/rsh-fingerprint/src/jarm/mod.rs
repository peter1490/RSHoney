//! JARM active TLS server fingerprint (salesforce/jarm v1.0, BSD-3-Clause).
//!
//! * [`build_probe`] / [`STANDARD_PROBES`]: the ten probe ClientHellos;
//! * [`probe_answer`], [`jarm_hash`], [`jarm_from_answers`]: pure, offline hashing of recorded
//!   answers (so lab captures can be hashed after the fact);
//! * [`scan`]: the async scanner, for lab references and our own decoys only.

mod hash;
mod probes;
mod scan;

pub use hash::{
    EMPTY_RAW, Jarm, JarmAnswer, MAX_ANSWER_BYTES, jarm_from_answers, jarm_hash, probe_answer,
};
pub use probes::{
    ALL_CIPHERS, GREASE_VALUES, JarmAlpn, JarmCipherList, JarmOrder, JarmProbeSpec,
    JarmSupportedVersions, JarmVersion, ProbeRandom, STANDARD_PROBES, build_probe, reorder,
};
pub use scan::{JarmProbeRecord, JarmScan, JarmScanOptions, JarmTarget, scan};

use crate::fingerprint::{Fingerprint, FingerprintKind};

/// JARM of recorded answers as a uniform [`Fingerprint`].
pub fn jarm_fingerprint(answers: &[JarmAnswer]) -> Fingerprint {
    let j = jarm_from_answers(answers);
    let per_probe: Vec<String> = answers.iter().map(probe_answer).collect();
    Fingerprint::new(FingerprintKind::Jarm, j.hash, Some(j.raw)).with_detail("answers", per_probe)
}
