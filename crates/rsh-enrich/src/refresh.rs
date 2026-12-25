//! Scheduled refresh of lists through a fetcher the caller supplies.
//!
//! The crate opens no connection for lists: a [`ListFetcher`] (HTTP through the platform's
//! egress, an object store, a file drop) returns the bytes of a list's `location`. A list
//! with a [`RefreshSpec`] in its [`ListSource`] is fetched every `every_secs` (plus a random
//! spread from `Env`), retried after `retry_secs` on failure, and its new content is only
//! accepted when it parses into at least `min_entries` entries and does not shrink by more
//! than `max_shrink_percent`; otherwise the previous content stays. Accepted content can be
//! written back to the list's `path` (temporary file, then rename) so a restart starts from
//! it. Validators (`etag`, `last_modified`) are passed back to the fetcher, which may answer
//! [`FetchResponse::NotModified`].
//!
//! [`ListRefresher`] is the schedule and the acceptance rules, without I/O;
//! [`crate::Enricher::refresh_lists`] and [`crate::Enricher::spawn_list_refresher`] drive it
//! and swap the list snapshot.

use std::collections::BTreeMap;
use std::path::Path;

use parking_lot::Mutex;
use rsh_base::BoxFuture;
use serde::{Deserialize, Serialize};

use crate::listfmt::{ListSource, ParseLimits, ParseReport, parse_list};
use crate::lists::NetList;

fn default_retry() -> u64 {
    300
}
fn default_jitter() -> u8 {
    10
}
fn default_min_entries() -> usize {
    1
}
fn default_true() -> bool {
    true
}

/// When and how a list is refreshed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefreshSpec {
    /// Where the fetcher gets the list (URL, object key…); opaque to this crate.
    pub location: String,
    /// Refresh period, seconds (at least 60).
    pub every_secs: u64,
    /// Delay after a failed or refused refresh, seconds.
    #[serde(default = "default_retry")]
    pub retry_secs: u64,
    /// Random spread added to each delay, percent of it (at most 50).
    #[serde(default = "default_jitter")]
    pub jitter_percent: u8,
    /// Fewest entries a new content must have to be accepted.
    #[serde(default = "default_min_entries")]
    pub min_entries: usize,
    /// Largest accepted shrink relative to the current content, percent; any when absent.
    #[serde(default)]
    pub max_shrink_percent: Option<u8>,
    /// Write accepted content to the list's `path`.
    #[serde(default = "default_true")]
    pub persist: bool,
}

impl RefreshSpec {
    /// Checks the numbers.
    pub fn validate(&self) -> Result<(), String> {
        if self.location.trim().is_empty() || self.location.len() > 4096 {
            return Err("location must be 1 to 4096 bytes".into());
        }
        if self.every_secs < 60 {
            return Err("every_secs must be at least 60".into());
        }
        if self.retry_secs == 0 {
            return Err("retry_secs must be positive".into());
        }
        if self.jitter_percent > 50 {
            return Err("jitter_percent must be at most 50".into());
        }
        if self.max_shrink_percent.is_some_and(|p| p > 100) {
            return Err("max_shrink_percent must be at most 100".into());
        }
        Ok(())
    }
}

/// One fetch the refresher asks for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchRequest {
    /// List name.
    pub list: String,
    /// [`RefreshSpec::location`].
    pub location: String,
    /// Validator from the last accepted fetch.
    pub etag: Option<String>,
    /// Validator from the last accepted fetch.
    pub last_modified: Option<String>,
    /// Largest body accepted ([`ListSource::max_bytes`]); the fetcher should stop reading
    /// beyond it.
    pub max_bytes: u64,
}

/// What a fetcher got.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FetchResponse {
    /// The content did not change since the validators.
    NotModified,
    /// New content.
    Content {
        /// The list's bytes.
        body: Vec<u8>,
        /// Validator to send next time.
        etag: Option<String>,
        /// Validator to send next time.
        last_modified: Option<String>,
    },
}

/// A fetch failed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FetchError {
    /// Any failure, described by the fetcher.
    #[error("fetch failed: {0}")]
    Failed(String),
    /// The body exceeded `max_bytes`.
    #[error("body larger than {0} bytes")]
    TooLarge(u64),
}

/// Fetches list content. Implemented by the caller.
pub trait ListFetcher: Send + Sync + 'static {
    /// Fetches `request.location`.
    fn fetch<'a>(
        &'a self,
        request: &'a FetchRequest,
    ) -> BoxFuture<'a, Result<FetchResponse, FetchError>>;
}

/// How one refresh ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum RefreshOutcome {
    /// New content accepted.
    Updated {
        /// Entries (prefixes and ASNs).
        entries: usize,
        /// Lines with issues.
        issues: usize,
        /// Whether it was written to the list's path.
        persisted: bool,
    },
    /// The fetcher reported no change.
    NotModified,
    /// The content was refused; the previous content stays.
    Rejected {
        /// Why.
        reason: String,
    },
    /// The fetch failed; the previous content stays.
    Failed {
        /// The error.
        error: String,
    },
}

/// Report of one refresh.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshReport {
    /// List name.
    pub list: String,
    /// Unix seconds.
    pub at: i64,
    /// Outcome.
    #[serde(flatten)]
    pub outcome: RefreshOutcome,
    /// Next scheduled refresh, Unix seconds.
    pub next_at: i64,
}

/// Schedule and validators of one list (serialisable, to survive restarts).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RefreshState {
    /// List name.
    pub list: String,
    /// Next refresh, Unix seconds.
    pub next_at: i64,
    /// Validator.
    pub etag: Option<String>,
    /// Validator.
    pub last_modified: Option<String>,
    /// Failed or refused refreshes in a row.
    pub consecutive_failures: u32,
    /// Last accepted or not-modified refresh, Unix seconds.
    pub last_success_at: Option<i64>,
    /// Last report.
    pub last: Option<RefreshReport>,
}

/// New content accepted for a list.
#[derive(Clone, Debug)]
pub struct AcceptedList {
    /// The list.
    pub list: NetList,
    /// The parse report.
    pub report: ParseReport,
    /// Bytes to persist, when the spec asks for it.
    pub persist: Option<Vec<u8>>,
    /// The text of the list, when it is small enough to keep
    /// ([`ListSource::keep_lines_bytes`]).
    pub text: Option<String>,
}

/// The refresh schedule of the lists that have a [`RefreshSpec`].
#[derive(Debug, Default)]
pub struct ListRefresher {
    sources: BTreeMap<String, ListSource>,
    limits: ParseLimits,
    states: Mutex<BTreeMap<String, RefreshState>>,
}

fn jittered(base: u64, percent: u8, random: u64) -> i64 {
    let spread = base.saturating_mul(u64::from(percent)) / 100;
    let extra = if spread == 0 {
        0
    } else {
        random % spread.saturating_add(1)
    };
    i64::try_from(base.saturating_add(extra)).unwrap_or(i64::MAX)
}

impl ListRefresher {
    /// The lists of `sources` with a refresh spec. The first refresh of each is due at
    /// `now` unless its content is known fresh (`updated_at` less than a period old).
    pub fn new(sources: &[ListSource], limits: ParseLimits, now: i64) -> Result<Self, String> {
        let mut map = BTreeMap::new();
        let mut states = BTreeMap::new();
        for s in sources {
            let Some(spec) = &s.refresh else { continue };
            spec.validate()
                .map_err(|e| format!("list {:?}: refresh: {e}", s.meta.name))?;
            let fresh_until = s.meta.updated_at.map(|t| {
                t.unix_timestamp()
                    .saturating_add(i64::try_from(spec.every_secs).unwrap_or(i64::MAX))
            });
            let next_at = fresh_until.map_or(now, |f| f.max(now));
            states.insert(
                s.meta.name.clone(),
                RefreshState {
                    list: s.meta.name.clone(),
                    next_at,
                    ..RefreshState::default()
                },
            );
            map.insert(s.meta.name.clone(), s.clone());
        }
        Ok(Self {
            sources: map,
            limits,
            states: Mutex::new(states),
        })
    }

    /// Whether any list is scheduled.
    pub fn is_empty(&self) -> bool {
        self.sources.is_empty()
    }

    /// The source of a scheduled list.
    pub fn source(&self, list: &str) -> Option<&ListSource> {
        self.sources.get(list)
    }

    /// The fetches due at `now`; each is rescheduled `retry_secs` ahead until
    /// [`ListRefresher::complete`] reports its outcome, so it is not handed out twice.
    pub fn due(&self, now: i64) -> Vec<FetchRequest> {
        let mut out = Vec::new();
        let mut states = self.states.lock();
        for (name, st) in states.iter_mut() {
            if st.next_at > now {
                continue;
            }
            let Some(src) = self.sources.get(name) else {
                continue;
            };
            let Some(spec) = &src.refresh else { continue };
            st.next_at = now.saturating_add(i64::try_from(spec.retry_secs).unwrap_or(i64::MAX));
            out.push(FetchRequest {
                list: name.clone(),
                location: spec.location.clone(),
                etag: st.etag.clone(),
                last_modified: st.last_modified.clone(),
                max_bytes: src.max_bytes,
            });
        }
        out
    }

    /// Earliest next refresh, Unix seconds.
    pub fn next_due(&self) -> Option<i64> {
        self.states.lock().values().map(|s| s.next_at).min()
    }

    /// Records the result of a fetch handed out by [`ListRefresher::due`]. `current` is the
    /// list's content now (for the shrink check); `random` spreads the next delay.
    pub fn complete(
        &self,
        list: &str,
        result: Result<FetchResponse, FetchError>,
        current: Option<&NetList>,
        now: i64,
        random: u64,
    ) -> (RefreshReport, Option<AcceptedList>) {
        let src = self.sources.get(list);
        let spec = src.and_then(|s| s.refresh.as_ref());
        let (outcome, accepted, validators) = match (src, spec, result) {
            (None, _, _) | (_, None, _) => (
                RefreshOutcome::Rejected {
                    reason: "list is not scheduled for refresh".into(),
                },
                None,
                None,
            ),
            (_, _, Err(e)) => (
                RefreshOutcome::Failed {
                    error: crate::listfmt::shorten(&e.to_string(), 200),
                },
                None,
                None,
            ),
            (_, _, Ok(FetchResponse::NotModified)) => (RefreshOutcome::NotModified, None, None),
            (
                Some(src),
                Some(spec),
                Ok(FetchResponse::Content {
                    body,
                    etag,
                    last_modified,
                }),
            ) => match self.accept(src, spec, body, current, now) {
                Ok(acc) => (
                    RefreshOutcome::Updated {
                        entries: acc.list.prefixes.len().saturating_add(acc.list.asns.len()),
                        issues: acc.report.issue_count,
                        persisted: false,
                    },
                    Some(acc),
                    Some((etag, last_modified)),
                ),
                Err(reason) => (RefreshOutcome::Rejected { reason }, None, None),
            },
        };
        let ok = matches!(
            outcome,
            RefreshOutcome::Updated { .. } | RefreshOutcome::NotModified
        );
        let delay = match spec {
            Some(s) if ok => jittered(s.every_secs, s.jitter_percent, random),
            Some(s) => jittered(s.retry_secs, s.jitter_percent, random),
            None => 3_600,
        };
        let next_at = now.saturating_add(delay);
        let report = RefreshReport {
            list: list.to_owned(),
            at: now,
            outcome,
            next_at,
        };
        let mut states = self.states.lock();
        if let Some(st) = states.get_mut(list) {
            st.next_at = next_at;
            if ok {
                st.consecutive_failures = 0;
                st.last_success_at = Some(now);
                if let Some((etag, lm)) = validators {
                    st.etag = etag.map(|e| crate::listfmt::shorten(&e, 256));
                    st.last_modified = lm.map(|l| crate::listfmt::shorten(&l, 256));
                }
            } else {
                st.consecutive_failures = st.consecutive_failures.saturating_add(1);
            }
            st.last = Some(report.clone());
        }
        (report, accepted)
    }

    fn accept(
        &self,
        src: &ListSource,
        spec: &RefreshSpec,
        body: Vec<u8>,
        current: Option<&NetList>,
        now: i64,
    ) -> Result<AcceptedList, String> {
        if u64::try_from(body.len()).unwrap_or(u64::MAX) > src.max_bytes {
            return Err(format!("body larger than {} bytes", src.max_bytes));
        }
        let text = String::from_utf8_lossy(&body);
        let report = parse_list(&text, src.format, &self.limits);
        let entries = report.prefixes.len().saturating_add(report.asns.len());
        if report.truncated {
            return Err("entry limit reached".into());
        }
        if entries < spec.min_entries {
            return Err(format!(
                "{entries} entries, fewer than min_entries {}",
                spec.min_entries
            ));
        }
        if let (Some(max), Some(cur)) = (spec.max_shrink_percent, current) {
            let before = cur.prefixes.len().saturating_add(cur.asns.len());
            let floor = before.saturating_sub(before.saturating_mul(usize::from(max)) / 100);
            if entries < floor {
                return Err(format!(
                    "{entries} entries, shrinking from {before} by more than {max}%"
                ));
            }
        }
        let text = (u64::try_from(body.len()).unwrap_or(u64::MAX) <= src.keep_lines_bytes)
            .then(|| text.into_owned());
        let mut meta = src.meta.clone();
        meta.updated_at = time::OffsetDateTime::from_unix_timestamp(now).ok();
        let list = NetList {
            meta,
            prefixes: report.prefixes.clone(),
            asns: report.asns.clone(),
        };
        Ok(AcceptedList {
            list,
            report,
            persist: spec.persist.then_some(body),
            text,
        })
    }

    /// The per-list states (to persist across restarts).
    pub fn states(&self) -> Vec<RefreshState> {
        self.states.lock().values().cloned().collect()
    }

    /// Restores states saved by [`ListRefresher::states`] (validators, schedule, counters) for
    /// the lists still scheduled.
    pub fn restore_states(&self, saved: Vec<RefreshState>) {
        let mut states = self.states.lock();
        for s in saved {
            if let Some(st) = states.get_mut(&s.list) {
                *st = s;
            }
        }
    }
}

/// Writes `bytes` to `path` through a temporary file in the same directory, then renames it.
pub(crate) fn persist(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "list".to_owned());
    let tmp = path.with_file_name(format!(".{name}.tmp"));
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}
