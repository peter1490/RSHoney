//! Detection: finding honeytokens in arbitrary bytes.
//!
//! For every byte layer (the input, then whatever decoding it yields):
//!
//! 1. **Candidate extraction by format.** Maximal runs over each carrier universe (the set
//!    of bytes its format can render), then windows inside the run: the whole run, windows
//!    between punctuation boundaries, and — for fixed-length formats — prefix, suffix and
//!    short slides. Each window is parsed by the format (word lists, checksums…).
//! 2. **Verification.** Each parsed value is opened under every key. Only an authentic
//!    envelope produces a trip, so the false-positive rate is set by the tag length, not by
//!    how token-like the text is.
//! 3. **Kind extractors** for binary carriers (DER/PEM key material).
//! 4. **Active set** (Aho-Corasick over registry values) when one is attached.
//! 5. **Transformations**: base64 / base64url runs (HTTP `Basic` credentials included), hex
//!    runs, percent-encoding and JSON escaping produce derived layers, scanned recursively up
//!    to [`ScanLimits::max_depth`].
//!
//! Streams are scanned in overlapping windows of bounded size; a trip seen twice in the
//! overlap is reported once. Every budget is explicit in [`ScanLimits`], and exhausting one
//! sets [`ScanStats::truncated`] instead of failing.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rsh_base::{CapturedCredential, CapturedSecret, Env, unix_seconds};
use serde::{Deserialize, Serialize};

use crate::envelope::{reconstruct_week, week_of};
use crate::format::{ByteSet, SecretFormat};
use crate::kind::Allowance;
use crate::minter::{Engine, Opened, disc_code, disc_hash};
use crate::registry::{ActiveSet, RegistryRecord};
use crate::transform::{base64_decode, hex_decode, json_unescape, percent_decode};
use crate::types::{
    DetectionMethod, DiscriminatorCode, KindClass, Location, PlacementId, TokenTrip, Transformation,
};

/// Explicit bounds on scanning work and memory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanLimits {
    /// Decoding depth (0 = no transformations).
    pub max_depth: u8,
    /// Shortest base64 / hex run decoded, in characters. `Basic` credentials are decoded
    /// from 4 characters.
    pub min_wrapped_len: usize,
    /// Decoded bytes allowed per window, all layers together.
    pub max_decoded_bytes: usize,
    /// Candidate windows examined per window.
    pub max_candidates: usize,
    /// Windows tried per run per carrier.
    pub max_windows_per_run: usize,
    /// Boundary positions recorded per run.
    pub max_boundaries_per_run: usize,
    /// For fixed-length formats, runs at most this much longer than the format are tried at
    /// every offset (finds tokens glued to other characters of their alphabet). Default 0:
    /// every offset of a long run is a verification, and long alphanumeric runs are common.
    pub max_slide: usize,
    /// Trips kept per window.
    pub max_trips: usize,
    /// Bytes of context on each side of a trip.
    pub context_bytes: usize,
    /// Streaming window size.
    pub window_size: usize,
    /// Streaming overlap: the longest token (or encoded region holding one) guaranteed to be
    /// found across window boundaries.
    pub overlap: usize,
    /// Keys derived from a passphrase (bcrypt, to open an encrypted OpenSSH key) per
    /// window, all layers and kinds together. See also
    /// [`Scanner::with_sealed_key_budget`].
    #[serde(default = "default_key_derivations")]
    pub max_key_derivations: u32,
}

fn default_key_derivations() -> u32 {
    4
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            max_depth: 3,
            min_wrapped_len: 16,
            max_decoded_bytes: 4 << 20,
            max_candidates: 2_000_000,
            max_windows_per_run: 256,
            max_boundaries_per_run: 4096,
            max_slide: 0,
            max_trips: 10_000,
            context_bytes: 24,
            window_size: 1 << 20,
            overlap: 64 << 10,
            max_key_derivations: default_key_derivations(),
        }
    }
}

/// Counters of one scan.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanStats {
    /// Input bytes.
    pub bytes: u64,
    /// Windows scanned.
    pub windows: u64,
    /// Byte layers scanned (input and decoded).
    pub layers: u64,
    /// Candidate windows parsed.
    pub candidates: u64,
    /// Envelope openings attempted (candidates × parses; each tries every key).
    pub verifications: u64,
    /// A budget ran out somewhere: tokens may have been missed.
    pub truncated: bool,
    /// Keys derived from a passphrase to open an encrypted OpenSSH key.
    #[serde(default)]
    pub key_derivations: u64,
    /// Times an encrypted key was left unopened because a derivation budget was spent (a
    /// key met twice counts twice).
    #[serde(default)]
    pub keys_not_tried: u64,
}

impl ScanStats {
    fn absorb(&mut self, o: &ScanStats) {
        self.bytes += o.bytes;
        self.windows += o.windows;
        self.layers += o.layers;
        self.candidates += o.candidates;
        self.verifications += o.verifications;
        self.truncated |= o.truncated;
        self.key_derivations += o.key_derivations;
        self.keys_not_tried += o.keys_not_tried;
    }
}

/// Trips and counters.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanReport {
    /// Trips, in stream order.
    pub trips: Vec<TokenTrip>,
    /// Counters.
    pub stats: ScanStats,
}

#[derive(Debug)]
struct Group {
    set: ByteSet,
    members: Vec<usize>,
    min_len: usize,
}

/// Why a credential check could not rule out every honey credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum NotTried {
    /// A candidate or key-derivation budget ran out.
    Budget,
    /// The challenge–response scheme is not one this crate computes.
    UnknownScheme,
    /// The challenge or the response is longer than 64 KiB.
    Oversized,
    /// HTTP Digest with `qop=auth-int`: the response covers the request body, which the
    /// capture does not carry.
    DigestBodyNotCaptured,
    /// The capture does not have the shape its scheme requires, or reads in more ways than
    /// are tried.
    Capture,
    /// SCRAM: the server's first message is missing or can be read in more than one way.
    ScramServerFirst,
    /// SCRAM: the iteration count is above 1 000 000, or zero.
    ScramIterations,
    /// LM: a candidate password has characters that depend on the client's code page.
    LmPassword,
    /// Scanning a field hit a limit.
    ScanTruncated,
    /// The check itself did not finish.
    Failed,
}

/// The trips of one captured credential, and whether the search was complete.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialReport {
    /// Trips, as [`Scanner::check_credential`] returns them.
    pub trips: Vec<TokenTrip>,
    /// Something that could have matched was not tried: a budget ran out, or the
    /// challenge–response exchange has a shape, size or parameter that cannot be computed.
    /// The absence of a trip then means "not found among what was tried", never "no match".
    pub not_all_tried: bool,
    /// Why, when `not_all_tried` is set; each reason once.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_tried: Vec<NotTried>,
}

/// A token bucket of key-derivation rounds, shared by a scanner and its clones.
#[derive(Debug)]
struct SharedRounds {
    burst: u64,
    per_second: u64,
    /// Rounds left, and the monotonic time up to which they were refilled.
    state: Mutex<(u64, Duration)>,
}

impl SharedRounds {
    fn new(burst: u64, per_second: u64, now: Duration) -> Self {
        Self {
            burst,
            per_second,
            state: Mutex::new((burst, now)),
        }
    }

    /// Takes `rounds` out of the bucket, if they are there.
    fn take(&self, now: Duration, rounds: u64) -> bool {
        // The pair is always whole, so a poisoned lock holds a usable one.
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let (left, at) = &mut *state;
        let elapsed = now.saturating_sub(*at).as_micros();
        let added = u128::from(self.per_second).saturating_mul(elapsed) / 1_000_000;
        // `at` moves only once something was added, so short intervals add up.
        if added > 0 {
            let added = u64::try_from(added).unwrap_or(u64::MAX);
            *left = left.saturating_add(added).min(self.burst);
            *at = now;
        }
        match left.checked_sub(rounds) {
            Some(rest) => {
                *left = rest;
                true
            }
            None => false,
        }
    }
}

/// Finds honeytokens. Cheap to clone (shared state behind `Arc`), `Send + Sync`.
#[derive(Clone)]
pub struct Scanner {
    engine: Option<Arc<Engine>>,
    active: Option<Arc<ActiveSet>>,
    env: Arc<dyn Env>,
    limits: ScanLimits,
    groups: Arc<Vec<Group>>,
    classes: Option<Arc<Vec<KindClass>>>,
    challenge_budget: usize,
    derivation_budget: u64,
    shared_rounds: Arc<SharedRounds>,
    /// bcrypt rounds for encrypted keys: a budget of its own, so that a flood of sealed keys
    /// leaves the challenge–response checks their rounds.
    sealed_rounds: Arc<SharedRounds>,
    kerberos_iterations: Vec<u32>,
}

impl fmt::Debug for Scanner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scanner")
            .field("mac", &self.engine.is_some())
            .field(
                "active_patterns",
                &self.active.as_ref().map(|a| a.pattern_count()),
            )
            .field("limits", &self.limits)
            .finish()
    }
}

/// Default bound on the key-derivation rounds of one challenge–response exchange: some
/// 480 candidates of SCRAM or Kerberos at their usual 4096 rounds.
const DERIVATION_BUDGET: u64 = 2_000_000;
/// Default bound on the key-derivation rounds of all exchanges together: ten exchanges of the
/// default budget at once, and one more for every second that passes.
const SHARED_BURST: u64 = 20_000_000;
const SHARED_PER_SECOND: u64 = 2_000_000;
/// bcrypt rounds that all scans of a scanner may spend on encrypted keys at once (64 keys as
/// `ssh-keygen` 9.6 writes them), and how many more for every second that passes.
const SEALED_BURST: u64 = 1536;
const SEALED_PER_SECOND: u64 = 48;

type TripKey = (String, String, PlacementId, Option<DiscriminatorCode>);

/// Whether two trips name the same carrier of the same token.
fn same_token(a: &TokenTrip, b: &TokenTrip) -> bool {
    a.kind == b.kind
        && a.role == b.role
        && a.placement == b.placement
        && a.discriminator == b.discriminator
        && a.field == b.field
}

fn key_of(t: &TokenTrip) -> TripKey {
    (t.kind.clone(), t.role.clone(), t.placement, t.discriminator)
}

impl Scanner {
    pub(crate) fn new(
        engine: Option<Arc<Engine>>,
        active: Option<Arc<ActiveSet>>,
        env: Arc<dyn Env>,
    ) -> Self {
        let mut groups: Vec<Group> = Vec::new();
        if let Some(e) = &engine {
            for (ci, entry) in e.carriers.iter().enumerate() {
                let free = e
                    .kinds
                    .get(entry.kind)
                    .and_then(|k| k.carriers().get(entry.carrier))
                    .is_some_and(|c| c.free_text);
                if !free {
                    continue;
                }
                let Some(f) = e.domain_of(entry).and_then(|d| d.format()) else {
                    continue;
                };
                let set = *f.universe();
                match groups.iter_mut().find(|g| g.set == set) {
                    Some(g) => {
                        g.members.push(ci);
                        g.min_len = g.min_len.min(f.min_len());
                    }
                    None => groups.push(Group {
                        set,
                        members: vec![ci],
                        min_len: f.min_len(),
                    }),
                }
            }
        }
        let shared_rounds = Arc::new(SharedRounds::new(
            SHARED_BURST,
            SHARED_PER_SECOND,
            env.monotonic(),
        ));
        let sealed_rounds = Arc::new(SharedRounds::new(
            SEALED_BURST,
            SEALED_PER_SECOND,
            env.monotonic(),
        ));
        Self {
            shared_rounds,
            sealed_rounds,
            engine,
            active,
            env,
            limits: ScanLimits::default(),
            groups: Arc::new(groups),
            classes: None,
            challenge_budget: 4096,
            derivation_budget: DERIVATION_BUDGET,
            kerberos_iterations: Vec::new(),
        }
    }

    /// A scanner that only knows an active set (no keys): exact matching of registry values,
    /// through the same transformations.
    pub fn from_active_set(active: ActiveSet, env: Arc<dyn Env>) -> Self {
        Self::new(None, Some(Arc::new(active)), env)
    }

    /// Attaches an active set (fast path and unsalted values).
    pub fn with_active_set(mut self, active: ActiveSet) -> Self {
        self.active = Some(Arc::new(active));
        self
    }

    /// Replaces the limits.
    pub fn with_limits(mut self, limits: ScanLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Restricts detection to kinds of these classes.
    pub fn restricted_to(mut self, classes: &[KindClass]) -> Self {
        self.classes = Some(Arc::new(classes.to_vec()));
        self
    }

    /// The limits.
    pub fn limits(&self) -> &ScanLimits {
        &self.limits
    }

    fn class_allowed(&self, c: KindClass) -> bool {
        self.classes.as_ref().is_none_or(|cs| cs.contains(&c))
    }

    /// Scans a buffer (a log line, a field, a file) in bounded windows.
    pub fn scan(&self, bytes: &[u8]) -> ScanReport {
        let mut s = self.stream();
        let mut trips = s.feed(bytes);
        let last = s.finish();
        trips.extend(last.trips);
        ScanReport {
            trips,
            stats: last.stats,
        }
    }

    /// Starts a streaming scan.
    pub fn stream(&self) -> ScanStream {
        ScanStream {
            scanner: self.clone(),
            buf: Vec::new(),
            buf_start: 0,
            recent: Vec::new(),
            stats: ScanStats::default(),
        }
    }

    /// Checks every field of a captured credential (user name, domain, workstation, secret).
    ///
    /// * Plaintext passwords and hash values are scanned like any text.
    /// * **Public keys** (SSH `publickey` offers): the blob is scanned (an RSA honey key's
    ///   modulus verifies by MAC), and its base64 form and fingerprint are matched against the
    ///   active set (Ed25519 and P-256 honey keys list their public blob there).
    /// * **Challenge–response** exchanges (`cram-md5`, `apop`, `ntlmv2`, `mysql_native_password`,
    ///   `caching_sha2_password`, `postgres-md5`, NTLMv1, SCRAM, HTTP Digest, Kerberos
    ///   encrypted timestamps): the response is recomputed from every
    ///   candidate honey password — the active set's password values, and passwords re-sealed
    ///   from a honey user name of the same kind found in this credential — at most
    ///   [`Scanner::with_challenge_budget`] candidates. A match is reported with the
    ///   [`Transformation::ChallengeResponse`] transformation.
    ///
    /// This returns the trips only. Where a person reads "no match" from an empty result, use
    /// [`Scanner::check_credential_report`], which says whether everything was tried. A
    /// challenge–response check computes hashes for up to seconds: from asynchronous code use
    /// [`Scanner::check_credential_async`].
    pub fn check_credential(&self, cred: &CapturedCredential) -> Vec<TokenTrip> {
        self.check_credential_report(cred).trips
    }

    /// [`Scanner::check_credential_report`] on a blocking thread of the Tokio runtime this is
    /// called in. A check that dies there reports that nothing was tried.
    pub async fn check_credential_async(&self, cred: CapturedCredential) -> CredentialReport {
        let scanner = self.clone();
        tokio::task::spawn_blocking(move || scanner.check_credential_report(&cred))
            .await
            .unwrap_or_else(|e| {
                tracing::error!(error = %e, "credential check did not finish");
                CredentialReport {
                    trips: Vec::new(),
                    not_all_tried: true,
                    not_tried: vec![NotTried::Failed],
                }
            })
    }

    /// [`Scanner::check_credential`], with whether everything was tried.
    pub fn check_credential_report(&self, cred: &CapturedCredential) -> CredentialReport {
        let mut not_tried = BTreeSet::new();
        let mut fields: Vec<(&str, Cow<'_, [u8]>)> = Vec::new();
        if let Some(u) = &cred.username {
            fields.push(("username", Cow::Borrowed(u.as_bytes())));
        }
        if let Some(d) = &cred.domain {
            fields.push(("domain", Cow::Borrowed(d.as_bytes())));
        }
        if let Some(w) = &cred.workstation {
            fields.push(("workstation", Cow::Borrowed(w.as_bytes())));
        }
        match &cred.secret {
            CapturedSecret::Plaintext { password } => {
                fields.push(("password", Cow::Borrowed(password.as_bytes())))
            }
            CapturedSecret::PlaintextBytes { password } => {
                fields.push(("password", Cow::Borrowed(password)))
            }
            CapturedSecret::Hash { value, .. } => {
                fields.push(("hash", Cow::Borrowed(value.as_bytes())))
            }
            CapturedSecret::PublicKey {
                fingerprint_sha256,
                blob,
                ..
            } => {
                use base64::Engine as _;
                let b64 = base64::engine::general_purpose::STANDARD.encode(blob);
                fields.push(("public_key", Cow::Borrowed(blob)));
                fields.push(("public_key", Cow::Owned(b64.into_bytes())));
                fields.push(("public_key", Cow::Borrowed(fingerprint_sha256.as_bytes())));
            }
            CapturedSecret::None | CapturedSecret::ChallengeResponse { .. } => {}
        }
        let mut out: Vec<TokenTrip> = Vec::new();
        for (name, bytes) in fields {
            let report = self.scan(&bytes);
            if report.stats.keys_not_tried > 0 {
                not_tried.insert(NotTried::Budget);
            } else if report.stats.truncated {
                not_tried.insert(NotTried::ScanTruncated);
            }
            for mut t in report.trips {
                t.field = Some(name.to_owned());
                if !out.iter().any(|o| same_token(o, &t)) {
                    out.push(t);
                }
            }
        }
        if let CapturedSecret::ChallengeResponse {
            scheme,
            challenge,
            response,
            ..
        } = &cred.secret
        {
            let proven =
                self.check_challenge(cred, scheme, challenge, response, &out, &mut not_tried);
            out.extend(proven);
        }
        CredentialReport {
            trips: out,
            not_all_tried: !not_tried.is_empty(),
            not_tried: not_tried.into_iter().collect(),
        }
    }

    /// Sets how many candidate passwords [`Scanner::check_credential`] tries against one
    /// challenge–response exchange (default 4096).
    pub fn with_challenge_budget(mut self, candidates: usize) -> Self {
        self.challenge_budget = candidates;
        self
    }

    /// Bounds the key-derivation rounds one challenge–response exchange may cost (default
    /// 2 000 000). SCRAM and Kerberos AES run thousands of hash rounds for each candidate
    /// password; the other schemes count one.
    pub fn with_derivation_budget(mut self, rounds: u64) -> Self {
        self.derivation_budget = rounds;
        self
    }

    /// Adds string-to-key iteration counts to try for Kerberos AES exchanges, besides the
    /// default of each encryption type: the counts the decoy KDCs announce. The first four
    /// between 1 and 1 000 000 are used.
    pub fn with_kerberos_iterations(mut self, iterations: Vec<u32>) -> Self {
        self.kerberos_iterations = iterations;
        self
    }

    /// Bounds the key-derivation rounds of all exchanges together: `burst` at once, refilled
    /// at `per_second` (default 20 000 000 and 2 000 000). This scanner and the clones made
    /// from it afterwards draw on the same rounds, from any thread. Exchanges whose candidates
    /// cost a single round do not draw on them, so a flood of costly ones leaves them checked.
    pub fn with_shared_derivation_budget(mut self, burst: u64, per_second: u64) -> Self {
        self.shared_rounds = Arc::new(SharedRounds::new(burst, per_second, self.env.monotonic()));
        self
    }

    /// Bounds the bcrypt rounds spent on encrypted OpenSSH keys found in what is scanned:
    /// `burst` at once, refilled at `per_second` (default 1536 and 48). This scanner and the
    /// clones made from it afterwards draw on the same rounds, from any thread. A key left
    /// unopened sets [`ScanStats::truncated`].
    pub fn with_sealed_key_budget(mut self, burst: u64, per_second: u64) -> Self {
        self.sealed_rounds = Arc::new(SharedRounds::new(burst, per_second, self.env.monotonic()));
        self
    }

    fn check_challenge(
        &self,
        cred: &CapturedCredential,
        scheme: &str,
        challenge: &[u8],
        response: &[u8],
        seen: &[TokenTrip],
        not_tried: &mut BTreeSet<NotTried>,
    ) -> Vec<TokenTrip> {
        let mut out = Vec::new();
        if !crate::challenge::supported(scheme) {
            not_tried.insert(NotTried::UnknownScheme);
            return out;
        }
        if response.len() > 64 * 1024 || challenge.len() > 64 * 1024 {
            not_tried.insert(NotTried::Oversized);
            return out;
        }
        let mut budget = self.challenge_budget;
        let mut rounds = self.derivation_budget;
        let plan = crate::challenge::plan(scheme, cred, challenge, &self.kerberos_iterations);
        if let Some(gap) = plan.gap {
            not_tried.insert(gap);
        }
        let (per_derivation, iterations) = (plan.cost, plan.iterations);
        // Takes one candidate of `derivations` out of every budget; false when one is spent.
        let mut afford = move |derivations: u64| {
            let cost = per_derivation.saturating_mul(derivations);
            let own = budget.checked_sub(1).zip(rounds.checked_sub(cost));
            let shared = || cost <= 1 || self.shared_rounds.take(self.env.monotonic(), cost);
            match own {
                Some(left) if shared() => {
                    (budget, rounds) = left;
                    true
                }
                _ => {
                    tracing::debug!(scheme, "challenge candidates left untried: budget spent");
                    false
                }
            }
        };
        let now = unix_seconds(self.env.as_ref());
        // `None`: the budget is spent. Otherwise whether `password` proves the response.
        let mut proves = |password: &str, not_tried: &mut BTreeSet<NotTried>| {
            let (derivations, gap) = crate::challenge::candidate(scheme, password);
            if let Some(gap) = gap {
                not_tried.insert(gap);
            }
            if !afford(derivations) {
                not_tried.insert(NotTried::Budget);
                return None;
            }
            Some(crate::challenge::verify(
                scheme,
                password,
                cred,
                challenge,
                response,
                &iterations,
            ))
        };
        // Passwords re-sealed from MAC trips on the identity fields.
        if let Some(engine) = &self.engine {
            for trip in seen.iter().filter(|t| t.method == DetectionMethod::Mac) {
                for (role, password) in engine.reseal_siblings(trip) {
                    match proves(&password, not_tried) {
                        None => return out,
                        Some(false) => continue,
                        Some(true) => {}
                    }
                    if let Some(mut t) =
                        self.verify_candidate(&trip.kind, &role, password.as_bytes())
                    {
                        t.transformations = vec![Transformation::ChallengeResponse];
                        t.field = Some("response".to_owned());
                        t.location = Location {
                            offset: 0,
                            length: response.len() as u64,
                            exact: false,
                        };
                        t.context = format!("«redacted {}/{}» via {scheme}", t.kind, t.role);
                        if !out.iter().any(|o| same_token(o, &t)) {
                            out.push(t);
                        }
                    }
                }
            }
        }
        // Passwords named by the active set.
        if let Some(active) = &self.active {
            let user = cred.username.as_deref().filter(|u| !u.is_empty());
            let names_user = |rec: &RegistryRecord| {
                user.is_some_and(|u| {
                    rec.exact_values
                        .iter()
                        .any(|v| v.value.eq_ignore_ascii_case(u))
                })
            };
            let theirs = active.records().iter().filter(|r| names_user(r));
            let others = active.records().iter().filter(|r| !names_user(r));
            for rec in theirs.chain(others) {
                if !self.class_allowed(rec.class) {
                    continue;
                }
                if rec.expires_at.is_some_and(|e| e <= now) {
                    continue;
                }
                for v in &rec.exact_values {
                    let is_password = match v.role.as_deref() {
                        Some(r) => r == "password" || rec.class == KindClass::Password,
                        None => rec.class == KindClass::Password,
                    };
                    if !is_password {
                        continue;
                    }
                    match proves(&v.value, not_tried) {
                        None => return out,
                        Some(false) => continue,
                        Some(true) => {}
                    }
                    let part = v
                        .role
                        .as_ref()
                        .and_then(|r| rec.parts.iter().find(|p| &p.role == r))
                        .or_else(|| rec.parts.first());
                    let t = TokenTrip {
                        kind: rec.kind.clone(),
                        class: rec.class,
                        role: v.role.clone().unwrap_or_else(|| "value".to_owned()),
                        placement: rec.placement,
                        discriminator: part.and_then(|p| p.discriminator),
                        key_id: Some(rec.key_id),
                        key_standing: None,
                        tier: part.map(|p| p.tier),
                        issued_week: Some(rec.issued_week),
                        location: Location {
                            offset: 0,
                            length: response.len() as u64,
                            exact: false,
                        },
                        transformations: vec![Transformation::ChallengeResponse],
                        context: format!("«redacted {}» via {scheme}", rec.kind),
                        method: DetectionMethod::ActiveSet,
                        token_id: Some(rec.token_id.clone()),
                        field: Some("response".to_owned()),
                    };
                    if !out.iter().any(|o| same_token(o, &t)) {
                        out.push(t);
                    }
                }
            }
        }
        out
    }

    /// Decodes which token a canary hit used. `hit` is whatever the canary endpoint saw: a
    /// DNS query name (any case, trailing dot allowed), a URL, a `Host` header, a request line.
    pub fn decode_canary_hit(&self, hit: &str) -> Vec<TokenTrip> {
        self.clone()
            .restricted_to(&[KindClass::CanaryDns, KindClass::CanaryUrl])
            .scan(hit.as_bytes())
            .trips
    }

    /// Whether `label` (a session id, an actor id) is the discriminator of `trip`.
    pub fn discriminator_matches(&self, trip: &TokenTrip, label: &str) -> bool {
        let (Some(e), Some(code), Some(kid)) = (&self.engine, trip.discriminator, trip.key_id)
        else {
            return false;
        };
        let Some(keys) = e.keyring.derived_by_id(kid) else {
            return false;
        };
        disc_code(Some(disc_hash(keys, label)), u32::from(code.bits)) == code.value
    }

    fn scan_window(&self, root: &[u8], base: u64, stats: &mut ScanStats) -> Vec<TokenTrip> {
        let now = unix_seconds(self.env.as_ref());
        let mut cx = Cx {
            now,
            now_week: week_of(now),
            candidates_left: self.limits.max_candidates,
            decoded_left: self.limits.max_decoded_bytes,
            keys_left: self.limits.max_key_derivations,
            found: Vec::new(),
            stats: ScanStats {
                bytes: root.len() as u64,
                windows: 1,
                ..Default::default()
            },
        };
        let mut queue: VecDeque<Layer<'_>> = VecDeque::new();
        queue.push_back(Layer {
            bytes: Cow::Borrowed(root),
            map: LayerMap::Identity,
            transforms: Vec::new(),
            depth: 0,
        });
        while let Some(layer) = queue.pop_front() {
            cx.stats.layers += 1;
            self.scan_layer(&mut cx, &layer);
            if layer.depth < self.limits.max_depth {
                self.derive_layers(&mut cx, &layer, &mut queue);
            }
        }
        stats.absorb(&cx.stats);
        let mut found = cx.found;
        // One trip per token: drop same-token trips whose spans overlap (a token found raw
        // and again through a decoded layer). MAC trips win over active-set trips.
        found.sort_by(|a, b| {
            key_of(&a.trip)
                .cmp(&key_of(&b.trip))
                .then(
                    (a.trip.method != DetectionMethod::Mac)
                        .cmp(&(b.trip.method != DetectionMethod::Mac)),
                )
                .then(a.start.cmp(&b.start))
        });
        let mut kept: Vec<Found> = Vec::new();
        for f in found {
            let dup = kept
                .iter()
                .rev()
                .take_while(|k| key_of(&k.trip) == key_of(&f.trip))
                .any(|k| k.start < f.end && f.start < k.end);
            if !dup {
                kept.push(f);
            }
        }
        kept.sort_by_key(|f| (f.start, f.end));
        kept.into_iter()
            .map(|f| {
                let mut t = f.trip;
                t.location.offset = base.saturating_add(f.start as u64);
                t.location.length = f.end.saturating_sub(f.start) as u64;
                let label = format!("redacted {}/{}", t.kind, t.role);
                t.context = context(root, f.start, f.end, self.limits.context_bytes, &label);
                t
            })
            .collect()
    }

    fn scan_layer(&self, cx: &mut Cx, layer: &Layer<'_>) {
        let bytes: &[u8] = &layer.bytes;
        if let Some(engine) = &self.engine {
            self.scan_text(cx, engine, layer, bytes);
            self.scan_extractors(cx, engine, layer, bytes);
        }
        if let Some(active) = &self.active {
            self.scan_active(cx, active, layer, bytes);
        }
    }

    fn scan_text(&self, cx: &mut Cx, engine: &Engine, layer: &Layer<'_>, bytes: &[u8]) {
        for g in self.groups.iter() {
            let members: Vec<usize> = g
                .members
                .iter()
                .copied()
                .filter(|ci| {
                    engine
                        .carriers
                        .get(*ci)
                        .and_then(|e| engine.kinds.get(e.kind))
                        .is_some_and(|k| self.class_allowed(k.class()))
                })
                .collect();
            if members.is_empty() {
                continue;
            }
            for (rs, re) in runs(bytes, &g.set, g.min_len.max(1)) {
                let bounds = boundaries(bytes, rs, re, self.limits.max_boundaries_per_run);
                for &ci in &members {
                    let Some(entry) = engine.carriers.get(ci) else {
                        continue;
                    };
                    let Some(fmt) = engine.domain_of(entry).and_then(|d| d.format()) else {
                        continue;
                    };
                    for (ws, we) in windows(rs, re, &bounds, fmt, &self.limits) {
                        if cx.candidates_left == 0 {
                            if !cx.stats.truncated {
                                tracing::debug!(
                                    limit = self.limits.max_candidates,
                                    "honeytoken scan: candidate budget exhausted"
                                );
                            }
                            cx.stats.truncated = true;
                            return;
                        }
                        cx.candidates_left -= 1;
                        cx.stats.candidates += 1;
                        let Some(cand) = bytes.get(ws..we) else {
                            continue;
                        };
                        for v in fmt.parse(cand) {
                            cx.stats.verifications += 1;
                            if let Some(op) = engine.open(ci, &v, cx.now) {
                                let mut transforms = layer.transforms.clone();
                                if fmt.case().is_insensitive()
                                    && fmt.render(&v).is_some_and(|r| r.as_bytes() != cand)
                                {
                                    transforms.push(Transformation::CaseChanged);
                                }
                                self.push_mac(
                                    cx,
                                    engine,
                                    ci,
                                    op,
                                    layer.map.span(ws, we),
                                    transforms,
                                );
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    fn scan_extractors(&self, cx: &mut Cx, engine: &Engine, layer: &Layer<'_>, bytes: &[u8]) {
        let shared = |rounds| self.sealed_rounds.take(self.env.monotonic(), rounds);
        for (ki, kind) in engine.kinds.iter().enumerate() {
            if !kind.has_extractor() || !self.class_allowed(kind.class()) {
                continue;
            }
            let mut ex = Vec::new();
            let mut allowance = Allowance::new(cx.keys_left, &shared);
            kind.extract_within(bytes, &mut ex, &mut allowance);
            let (left, made, refused) = allowance.spent();
            cx.keys_left = left;
            cx.stats.key_derivations += made;
            cx.stats.keys_not_tried += refused;
            cx.stats.truncated |= refused > 0;
            for x in ex.into_iter().take(self.limits.max_trips) {
                let Some(&ci) = engine.by_kind.get(ki).and_then(|v| v.get(x.carrier)) else {
                    continue;
                };
                cx.stats.candidates += 1;
                cx.stats.verifications += 1;
                if let Some(op) = engine.open(ci, &x.value, cx.now) {
                    let mut transforms = layer.transforms.clone();
                    transforms.extend(x.transformations);
                    self.push_mac(
                        cx,
                        engine,
                        ci,
                        op,
                        layer.map.span(x.start, x.end),
                        transforms,
                    );
                }
            }
        }
    }

    fn scan_active(&self, cx: &mut Cx, active: &ActiveSet, layer: &Layer<'_>, bytes: &[u8]) {
        for (insensitive, m) in active.find(bytes, self.limits.max_trips) {
            let Some(entry) = active.entry(insensitive, m.entry) else {
                continue;
            };
            let Some(rec) = active.record(entry.record) else {
                continue;
            };
            if !self.class_allowed(rec.class) {
                continue;
            }
            let part = entry
                .role
                .as_ref()
                .and_then(|r| rec.parts.iter().find(|p| &p.role == r))
                .or_else(|| rec.parts.first());
            let (start, end, exact) = layer.map.span(m.start, m.end);
            if cx.found.len() >= self.limits.max_trips {
                cx.stats.truncated = true;
                return;
            }
            cx.found.push(Found {
                start,
                end,
                trip: TokenTrip {
                    kind: rec.kind.clone(),
                    class: rec.class,
                    role: entry.role.clone().unwrap_or_else(|| "value".to_owned()),
                    placement: rec.placement,
                    discriminator: part.and_then(|p| p.discriminator),
                    key_id: Some(rec.key_id),
                    key_standing: None,
                    tier: part.map(|p| p.tier),
                    issued_week: Some(rec.issued_week),
                    location: Location {
                        offset: 0,
                        length: 0,
                        exact,
                    },
                    transformations: layer.transforms.clone(),
                    context: String::new(),
                    method: DetectionMethod::ActiveSet,
                    token_id: Some(rec.token_id.clone()),
                    field: None,
                },
            });
        }
    }

    fn push_mac(
        &self,
        cx: &mut Cx,
        engine: &Engine,
        ci: usize,
        op: Opened,
        span: (usize, usize, bool),
        transformations: Vec<Transformation>,
    ) {
        if cx.found.len() >= self.limits.max_trips {
            if !cx.stats.truncated {
                tracing::debug!(
                    limit = self.limits.max_trips,
                    "honeytoken scan: trip limit reached"
                );
            }
            cx.stats.truncated = true;
            return;
        }
        let (start, end, exact) = span;
        if let Some(trip) = mac_trip(engine, ci, op, cx.now_week, exact, transformations) {
            cx.found.push(Found { start, end, trip });
        }
    }

    /// Verifies `candidate` as a whole against carrier `role` of kind `kind`: no extraction,
    /// no transformations beyond the format's own case folding. For a decoy checking a
    /// submitted value against the one kind it expects.
    pub fn verify_candidate(&self, kind: &str, role: &str, candidate: &[u8]) -> Option<TokenTrip> {
        let engine = self.engine.as_ref()?;
        let ki = engine.kind_index(kind)?;
        let k = engine.kinds.get(ki)?;
        let ci = engine.by_kind.get(ki)?.iter().copied().find(|ci| {
            engine
                .carriers
                .get(*ci)
                .and_then(|e| k.carriers().get(e.carrier))
                .is_some_and(|c| c.role == role)
        })?;
        let fmt = engine
            .carriers
            .get(ci)
            .and_then(|e| engine.domain_of(e))
            .and_then(|d| d.format())?;
        let now = unix_seconds(self.env.as_ref());
        fmt.parse(candidate).into_iter().find_map(|v| {
            let op = engine.open(ci, &v, now)?;
            let mut transforms = Vec::new();
            if fmt.case().is_insensitive()
                && fmt.render(&v).is_some_and(|r| r.as_bytes() != candidate)
            {
                transforms.push(Transformation::CaseChanged);
            }
            let mut t = mac_trip(engine, ci, op, week_of(now), true, transforms)?;
            t.location.length = candidate.len() as u64;
            t.context = format!("«redacted {}/{}»", t.kind, t.role);
            Some(t)
        })
    }

    fn derive_layers<'a>(&self, cx: &mut Cx, layer: &Layer<'a>, queue: &mut VecDeque<Layer<'a>>) {
        let bytes: &[u8] = &layer.bytes;
        let depth = layer.depth.saturating_add(1);
        let min = self.limits.min_wrapped_len.max(4);
        let mut push = |cx: &mut Cx, decoded: Vec<u8>, map: LayerMap, t: Transformation| {
            if decoded.is_empty() {
                return;
            }
            if decoded.len() > cx.decoded_left {
                if !cx.stats.truncated {
                    tracing::debug!(
                        limit = self.limits.max_decoded_bytes,
                        "honeytoken scan: decoded-byte budget exhausted"
                    );
                }
                cx.stats.truncated = true;
                return;
            }
            cx.decoded_left -= decoded.len();
            let mut transforms = layer.transforms.clone();
            transforms.push(t);
            queue.push_back(Layer {
                bytes: Cow::Owned(decoded),
                map,
                transforms,
                depth,
            });
        };

        // base64 / base64url (and HTTP Basic credentials).
        let b64 = ByteSet::from_bytes(
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_",
        );
        for (rs, mut re) in runs(bytes, &b64, 4) {
            let basic = preceded_by_basic(bytes, rs);
            if re - rs < min && !basic {
                continue;
            }
            for _ in 0..2 {
                if bytes.get(re) == Some(&b'=') {
                    re += 1;
                }
            }
            let Some(run) = bytes.get(rs..re) else {
                continue;
            };
            let url = run.iter().any(|b| *b == b'-' || *b == b'_');
            let std = run.iter().any(|b| *b == b'+' || *b == b'/');
            if url && std {
                continue;
            }
            if let Some(dec) = base64_decode(run, url)
                && dec.len() >= 3
            {
                let t = if basic {
                    Transformation::BasicAuth
                } else if url {
                    Transformation::Base64Url
                } else {
                    Transformation::Base64
                };
                push(cx, dec, layer.map.region(rs, re), t);
            }
        }

        // Hex.
        let hex = ByteSet::from_bytes(b"0123456789abcdefABCDEF");
        for (rs, re) in runs(bytes, &hex, min) {
            let even_end = re - ((re - rs) % 2);
            if let Some(dec) = bytes.get(rs..even_end).and_then(hex_decode) {
                push(cx, dec, layer.map.region(rs, even_end), Transformation::Hex);
            }
        }

        // Percent-encoding and JSON escapes, per run of printable bytes.
        let has_pct = bytes.contains(&b'%');
        let has_bs = bytes.contains(&b'\\');
        if has_pct || has_bs {
            let mut printable = ByteSet::default();
            for b in 0x21u8..=0x7e {
                printable.insert(b);
            }
            for (rs, re) in runs(bytes, &printable, 3) {
                let Some(run) = bytes.get(rs..re) else {
                    continue;
                };
                if has_pct && let Some((dec, map)) = percent_decode(run) {
                    push(
                        cx,
                        dec,
                        layer.map.compose(rs, &map, re),
                        Transformation::UrlEncoded,
                    );
                }
                if has_bs && let Some((dec, map)) = json_unescape(run) {
                    push(
                        cx,
                        dec,
                        layer.map.compose(rs, &map, re),
                        Transformation::JsonEscaped,
                    );
                }
            }
        }
    }
}

fn mac_trip(
    engine: &Engine,
    ci: usize,
    op: Opened,
    now_week: u32,
    exact: bool,
    transformations: Vec<Transformation>,
) -> Option<TokenTrip> {
    let entry = engine.carriers.get(ci)?;
    let kind = engine.kinds.get(entry.kind)?;
    let carrier = kind.carriers().get(entry.carrier)?;
    let tier = entry.layout.tier;
    Some(TokenTrip {
        kind: kind.id().to_owned(),
        class: kind.class(),
        role: carrier.role.clone(),
        placement: PlacementId(op.payload.placement),
        discriminator: (op.payload.disc != 0).then(|| DiscriminatorCode {
            value: op.payload.disc,
            bits: u8::try_from(tier.disc_bits()).unwrap_or(u8::MAX),
        }),
        key_id: Some(op.key_id),
        key_standing: Some(op.standing),
        tier: Some(tier),
        issued_week: reconstruct_week(op.payload.week, tier.week_bits(), now_week),
        location: Location {
            offset: 0,
            length: 0,
            exact,
        },
        transformations,
        context: String::new(),
        method: DetectionMethod::Mac,
        token_id: None,
        field: None,
    })
}

struct Cx {
    now: u64,
    now_week: u32,
    candidates_left: usize,
    decoded_left: usize,
    keys_left: u32,
    found: Vec<Found>,
    stats: ScanStats,
}

struct Found {
    start: usize,
    end: usize,
    trip: TokenTrip,
}

/// Maps layer positions back to positions in the window.
enum LayerMap {
    Identity,
    /// Window position of each layer byte.
    Exact(Vec<usize>),
    /// The whole layer came from this window span.
    Region(usize, usize),
}

impl LayerMap {
    fn root(&self, i: usize) -> Option<usize> {
        match self {
            LayerMap::Identity => Some(i),
            LayerMap::Exact(m) => m.get(i).copied(),
            LayerMap::Region(..) => None,
        }
    }

    /// Window span of layer span `[s, e)`, and whether it is exact.
    fn span(&self, s: usize, e: usize) -> (usize, usize, bool) {
        match self {
            LayerMap::Region(a, b) => (*a, *b, false),
            _ => {
                let start = self.root(s).unwrap_or(0);
                let end = e
                    .checked_sub(1)
                    .and_then(|l| self.root(l))
                    .map_or(start, |p| p + 1);
                (start, end.max(start), true)
            }
        }
    }

    /// Region map for layer span `[s, e)` decoded wholesale.
    fn region(&self, s: usize, e: usize) -> LayerMap {
        let (a, b, _) = self.span(s, e);
        LayerMap::Region(a, b)
    }

    /// Exact map for a run `[rs, re)` decoded byte-wise (`local[i]` = run offset of byte i).
    fn compose(&self, rs: usize, local: &[usize], re: usize) -> LayerMap {
        match self {
            LayerMap::Region(..) => self.region(rs, re),
            _ => LayerMap::Exact(
                local
                    .iter()
                    .map(|&o| self.root(rs + o).unwrap_or(rs))
                    .collect(),
            ),
        }
    }
}

struct Layer<'a> {
    bytes: Cow<'a, [u8]>,
    map: LayerMap,
    transforms: Vec<Transformation>,
    depth: u8,
}

/// Maximal runs of bytes in `set` with length ≥ `min_len`.
fn runs(bytes: &[u8], set: &ByteSet, min_len: usize) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    for (i, &b) in bytes.iter().enumerate() {
        match (set.contains(b), start) {
            (true, None) => start = Some(i),
            (false, Some(s)) => {
                if i - s >= min_len {
                    out.push((s, i));
                }
                start = None;
            }
            _ => {}
        }
    }
    if let Some(s) = start
        && bytes.len().saturating_sub(s) >= min_len
    {
        out.push((s, bytes.len()));
    }
    out
}

struct Bounds {
    starts: Vec<usize>,
    ends: Vec<usize>,
}

/// Start positions (run start, or after a non-alphanumeric byte) and end positions (run end,
/// or before a non-alphanumeric byte) inside a run.
fn boundaries(bytes: &[u8], rs: usize, re: usize, cap: usize) -> Bounds {
    let mut starts = vec![rs];
    let mut ends = Vec::new();
    for i in rs + 1..re {
        let prev = bytes.get(i - 1).copied().unwrap_or(0);
        let cur = bytes.get(i).copied().unwrap_or(0);
        if !prev.is_ascii_alphanumeric() && starts.len() < cap {
            starts.push(i);
        }
        if !cur.is_ascii_alphanumeric() && ends.len() < cap {
            ends.push(i);
        }
        if starts.len() >= cap && ends.len() >= cap {
            break;
        }
    }
    ends.push(re);
    Bounds { starts, ends }
}

fn windows(
    rs: usize,
    re: usize,
    b: &Bounds,
    fmt: &SecretFormat,
    limits: &ScanLimits,
) -> Vec<(usize, usize)> {
    let (minl, maxl) = (fmt.min_len(), fmt.max_len());
    let len = re - rs;
    let mut out = Vec::new();
    if len < minl {
        return out;
    }
    if len <= maxl {
        out.push((rs, re));
    } else if fmt.is_fixed_len() && len - maxl <= limits.max_slide {
        out.extend((rs..=re - maxl).map(|s| (s, s + maxl)));
    }
    'outer: for &s in &b.starts {
        let lo = s.saturating_add(minl);
        let hi = s.saturating_add(maxl);
        let first = b.ends.partition_point(|&e| e < lo);
        for &e in b.ends.get(first..).unwrap_or_default() {
            if e > hi {
                break;
            }
            out.push((s, e));
            if out.len() >= limits.max_windows_per_run.saturating_mul(2) {
                break 'outer;
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out.truncate(limits.max_windows_per_run);
    out
}

fn preceded_by_basic(bytes: &[u8], rs: usize) -> bool {
    rs >= 6
        && bytes
            .get(rs - 6..rs)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"basic "))
}

fn escape(out: &mut String, bytes: &[u8]) {
    for &b in bytes {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7e => out.push(char::from(b)),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
}

fn context(root: &[u8], s: usize, e: usize, n: usize, label: &str) -> String {
    let s = s.min(root.len());
    let e = e.clamp(s, root.len());
    let a = s.saturating_sub(n);
    let b = e.saturating_add(n).min(root.len());
    let mut out = String::new();
    escape(&mut out, root.get(a..s).unwrap_or_default());
    out.push('«');
    out.push_str(label);
    out.push('»');
    escape(&mut out, root.get(e..b).unwrap_or_default());
    out
}

/// A streaming scan: feed chunks, collect trips, call [`ScanStream::finish`] at the end.
/// Memory is bounded by `window_size + overlap` plus decoded layers.
pub struct ScanStream {
    scanner: Scanner,
    buf: Vec<u8>,
    buf_start: u64,
    recent: Vec<(TripKey, u64, u64)>,
    stats: ScanStats,
}

impl fmt::Debug for ScanStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScanStream")
            .field("buffered", &self.buf.len())
            .field("offset", &self.buf_start)
            .field("stats", &self.stats)
            .finish()
    }
}

impl ScanStream {
    /// Feeds a chunk; returns the trips completed so far.
    pub fn feed(&mut self, mut chunk: &[u8]) -> Vec<TokenTrip> {
        let window = self.scanner.limits.window_size.max(1);
        let cap = window.saturating_add(self.scanner.limits.overlap);
        let mut out = Vec::new();
        while !chunk.is_empty() {
            let room = cap.saturating_sub(self.buf.len()).max(1);
            let take = room.min(chunk.len());
            let (head, tail) = chunk.split_at(take);
            self.buf.extend_from_slice(head);
            chunk = tail;
            if self.buf.len() >= cap {
                self.flush(&mut out);
                let drain = window.min(self.buf.len());
                self.buf.drain(..drain);
                self.buf_start = self.buf_start.saturating_add(drain as u64);
                let start = self.buf_start;
                self.recent.retain(|(_, _, end)| *end > start);
            }
        }
        out
    }

    fn flush(&mut self, out: &mut Vec<TokenTrip>) {
        let mut stats = ScanStats::default();
        let trips = self
            .scanner
            .scan_window(&self.buf, self.buf_start, &mut stats);
        // Only the first scan of a byte counts it as input.
        stats.bytes = 0;
        self.stats.absorb(&stats);
        for t in trips {
            let k = key_of(&t);
            let (s, e) = (
                t.location.offset,
                t.location.offset.saturating_add(t.location.length),
            );
            if self
                .recent
                .iter()
                .any(|(rk, rs, re)| rk == &k && *rs < e && s < *re)
            {
                continue;
            }
            if self.recent.len() < self.scanner.limits.max_trips {
                self.recent.push((k, s, e));
            }
            out.push(t);
        }
    }

    /// Bytes currently buffered (never more than `window_size + overlap`).
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    /// Counters so far.
    pub fn stats(&self) -> &ScanStats {
        &self.stats
    }

    /// Scans what remains buffered and returns the last trips with the total counters.
    pub fn finish(mut self) -> ScanReport {
        let mut trips = Vec::new();
        if !self.buf.is_empty() {
            self.flush(&mut trips);
        }
        self.stats.bytes = self.buf_start.saturating_add(self.buf.len() as u64);
        ScanReport {
            trips,
            stats: self.stats,
        }
    }
}
