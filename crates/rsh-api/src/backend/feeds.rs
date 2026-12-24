//! The pipeline's feeds on the rows the workers write: `feeds` (one row per feed the publish
//! stage keeps: its observed feed and one per destination) and `published_indicators` (the
//! indicators published to each).
//!
//! They are served read-only (`origin: pipeline`) beside the feeds created through the API.
//! An indicator type the API's feed contract has no kind for (`email`, `file_path`…: the
//! pipeline's observed feed keeps every type it extracts) is not served; a withdrawn indicator
//! is not served either. Entry lists read at most [`MAX_SCAN`] indicators of the feed, newest
//! first, and are evaluated in memory with an exact total.

use std::collections::BTreeSet;
use std::sync::Arc;

use rsh_base::BoxFuture;
use rsh_core::Timestamp;
use rsh_store::state::model::{Feed as FeedRow, Indicator as IndicatorRow, Tlp as RowTlp};
use rsh_store::state::value::SqlValue;
use rsh_store::state::{Cond, Entity, RowFilter, RowQuery, RowSort, StateStore, StoredRow};

use super::store_error;
use crate::ids::FeedId;
use crate::list::{ListQuery, PageOut};
use crate::modules::credentials::rows::select_rows;
use crate::modules::sharing::model::{
    Audience, Feed, FeedFormat, FeedOrigin, FeedPurpose, FeedSourceClass, HashAlgorithm,
    IndicatorKind, PublicationState, PublishedEntry, Tlp,
};
use crate::modules::sharing::ports::PipelineFeeds;

/// Most indicators one entry list reads.
pub const MAX_SCAN: usize = 10_000;
/// Most pipeline feeds read.
pub const MAX_FEEDS: u32 = 1_000;
/// Who the API names as the writer of pipeline feeds and entries.
pub const PIPELINE_ACTOR: &str = "system:workers";
/// Lifetime reported for an entry the pipeline gave no expiry (the longest a feed allows).
const DEFAULT_TTL_SECS: u64 = 90 * 86_400;

fn decode<E: Entity>(r: &StoredRow) -> Option<E> {
    let id = rsh_core::ids::Id::from_uuid(r.id).ok()?;
    E::from_row(id, r.values.clone()).ok()
}

fn tlp(t: RowTlp) -> Tlp {
    match t {
        RowTlp::Clear => Tlp::Clear,
        RowTlp::Green => Tlp::Green,
        RowTlp::Amber => Tlp::Amber,
        RowTlp::AmberStrict => Tlp::AmberStrict,
        RowTlp::Red => Tlp::Red,
    }
}

fn format(f: &str) -> FeedFormat {
    match f.to_ascii_lowercase().as_str() {
        "stix" | "stix21" | "stix2" | "taxii" => FeedFormat::Stix,
        "misp" => FeedFormat::Misp,
        "csv" => FeedFormat::Csv,
        "plain" | "text" | "txt" => FeedFormat::Plain,
        _ => FeedFormat::Jsonl,
    }
}

/// The API's view of a pipeline feed row.
pub fn feed_of(row: &FeedRow, created_at: Timestamp) -> Option<Feed> {
    let id = FeedId::from_uuid(row.id.uuid()).ok()?;
    let delivery = if row.enabled {
        "delivered by the workers"
    } else {
        "delivery switched off in the pipeline"
    };
    Some(Feed {
        id,
        name: row.name.clone(),
        description: Some(format!(
            "Written by the pipeline (format `{}`, {delivery}); read-only here.",
            row.format
        )),
        purpose: FeedPurpose::IndicatorSet,
        kinds: IndicatorKind::ALL.iter().copied().collect(),
        format: format(&row.format),
        audience: if row.audience.eq_ignore_ascii_case("external") {
            Audience::External
        } else {
            Audience::Internal
        },
        recipient: None,
        min_confidence: 0,
        max_ttl_secs: DEFAULT_TTL_SECS,
        max_entries: 1_000_000,
        publication: PublicationState::Active,
        approval: None,
        created_by: PIPELINE_ACTOR.to_owned(),
        created_at,
        tlp: Some(tlp(row.tlp)),
        origin: FeedOrigin::Pipeline,
    })
}

/// Kind, algorithm and method of a pipeline indicator type (`None`: no kind in the contract).
fn kind_of(indicator_type: &str) -> Option<(IndicatorKind, Option<HashAlgorithm>, Option<String>)> {
    let t = indicator_type.to_ascii_lowercase();
    Some(match t.as_str() {
        "ipv4" | "ipv6" | "ip" | "address" => (IndicatorKind::Address, None, None),
        "network" | "cidr" => (IndicatorKind::Network, None, None),
        "url" => (IndicatorKind::Url, None, None),
        "domain" => (IndicatorKind::Domain, None, None),
        "md5" => (IndicatorKind::FileHash, Some(HashAlgorithm::Md5), None),
        "sha1" => (IndicatorKind::FileHash, Some(HashAlgorithm::Sha1), None),
        "sha256" => (IndicatorKind::FileHash, Some(HashAlgorithm::Sha256), None),
        "sha512" => (IndicatorKind::FileHash, Some(HashAlgorithm::Sha512), None),
        "ja3" | "ja3s" | "ja4" | "ja4h" | "hassh" => {
            (IndicatorKind::ClientFingerprint, None, Some(t.clone()))
        }
        _ => return None,
    })
}

/// The API's view of a published indicator (`None`: withdrawn, or no kind in the contract).
pub fn entry_of(
    row: &IndicatorRow,
    feed: FeedId,
    feed_tlp: Option<Tlp>,
    updated_at: Timestamp,
) -> Option<PublishedEntry> {
    if row.withdrawn_at.is_some() {
        return None;
    }
    let (kind, algorithm, method) = kind_of(&row.indicator_type)?;
    let value = row.value.trim().to_owned();
    if value.is_empty() {
        return None;
    }
    let key = match (&algorithm, &method) {
        (Some(a), _) => format!("{}:{}:{value}", kind.as_str(), a.as_str()),
        (None, Some(m)) => format!("{}:{m}:{value}", kind.as_str()),
        (None, None) => format!("{}:{value}", kind.as_str()),
    };
    let confidence = row
        .confidence
        .filter(|c| c.is_finite())
        .map_or(0, |c| (c.clamp(0.0, 1.0) * 100.0).round() as u8);
    let published = row.first_published;
    let expires = row.expires_at.unwrap_or_else(|| {
        published
            .checked_add(std::time::Duration::from_secs(DEFAULT_TTL_SECS))
            .unwrap_or(published)
    });
    Some(PublishedEntry {
        feed_id: feed,
        key,
        kind,
        value,
        algorithm,
        method,
        confidence,
        first_seen: published,
        last_seen: updated_at.max(published),
        expires,
        source_class: FeedSourceClass::Unknown,
        max_stage: None,
        honey_credential: false,
        tags: BTreeSet::new(),
        vulns: BTreeSet::new(),
        sessions: Vec::new(),
        session_count: 0,
        published_at: published,
        published_by: PIPELINE_ACTOR.to_owned(),
        updated_at: updated_at.max(published),
        tlp: feed_tlp,
    })
}

/// [`PipelineFeeds`] on the `feeds` and `published_indicators` tables.
pub struct StorePipelineFeeds {
    state: Arc<dyn StateStore>,
    max_scan: usize,
}

impl StorePipelineFeeds {
    /// Over `state`; an entry list reads at most `max_scan` indicators.
    pub fn new(state: Arc<dyn StateStore>, max_scan: usize) -> Self {
        Self {
            state,
            max_scan: max_scan.clamp(1, MAX_SCAN),
        }
    }

    async fn feed_rows(&self) -> Result<Vec<(FeedRow, Timestamp)>, String> {
        let mut q = RowQuery::new(MAX_FEEDS.min(self.state.limits().max_list_rows));
        q.sort = vec![RowSort::new("name", false)];
        let page = self
            .state
            .query_rows(FeedRow::TABLE, &q)
            .await
            .map_err(|e| store_error(e).to_string())?;
        Ok(page
            .rows
            .iter()
            .filter(|r| r.meta.deleted_at.is_none())
            .filter_map(|r| decode::<FeedRow>(r).map(|f| (f, r.meta.created_at)))
            .collect())
    }

    async fn feed(&self, id: FeedId) -> Result<Option<Feed>, String> {
        Ok(self
            .feed_rows()
            .await?
            .iter()
            .filter_map(|(r, at)| feed_of(r, *at))
            .find(|f| f.id == id))
    }

    fn by_feed(feed: FeedId) -> RowFilter {
        RowFilter::and([
            RowFilter::Cond(Cond::Eq("feed_id".into(), SqlValue::Uuid(feed.uuid()))),
            RowFilter::Cond(Cond::IsNull("withdrawn_at".into())),
        ])
    }
}

impl PipelineFeeds for StorePipelineFeeds {
    fn collections(&self) -> BoxFuture<'_, Result<Vec<Feed>, String>> {
        Box::pin(async move {
            Ok(self
                .feed_rows()
                .await?
                .iter()
                // A feed switched off in the pipeline is published nowhere.
                .filter(|(r, _)| r.enabled)
                .filter_map(|(r, at)| feed_of(r, *at))
                .collect())
        })
    }

    fn feeds(&self) -> BoxFuture<'_, Result<Vec<Feed>, String>> {
        Box::pin(async move {
            Ok(self
                .feed_rows()
                .await?
                .iter()
                .filter_map(|(r, at)| feed_of(r, *at))
                .collect())
        })
    }

    fn entries<'a>(
        &'a self,
        feed: FeedId,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<PublishedEntry>, String>> {
        Box::pin(async move {
            let feed_tlp = self.feed(feed).await?.and_then(|f| f.tlp);
            let page_size = self.state.limits().max_list_rows.clamp(1, 1_000);
            let mut q = RowQuery::new(page_size);
            q.filter = Self::by_feed(feed);
            q.sort = vec![RowSort::new("first_published", true)];
            q.id_descending = true;
            let mut rows = Vec::new();
            let mut read = 0usize;
            while read < self.max_scan {
                let page = self
                    .state
                    .query_rows(IndicatorRow::TABLE, &q)
                    .await
                    .map_err(|e| store_error(e).to_string())?;
                read = read.saturating_add(page.rows.len());
                for r in &page.rows {
                    if let Some(e) = decode::<IndicatorRow>(r)
                        .and_then(|i| entry_of(&i, feed, feed_tlp, r.meta.updated_at))
                    {
                        rows.push((e.key.clone(), e));
                    }
                }
                match page.next {
                    Some(next) if !page.rows.is_empty() => q.after = Some(next),
                    _ => break,
                }
            }
            Ok(select_rows(rows, query))
        })
    }

    fn all(
        &self,
        feed: FeedId,
        limit: usize,
    ) -> BoxFuture<'_, Result<Option<Vec<PublishedEntry>>, String>> {
        Box::pin(async move {
            let feed_tlp = self.feed(feed).await?.and_then(|f| f.tlp);
            let page_size = self.state.limits().max_list_rows.clamp(1, 1_000);
            let mut q = RowQuery::new(page_size);
            q.filter = Self::by_feed(feed);
            q.sort = vec![RowSort::new("first_published", true)];
            q.id_descending = true;
            let mut out = Vec::new();
            loop {
                let page = self
                    .state
                    .query_rows(IndicatorRow::TABLE, &q)
                    .await
                    .map_err(|e| store_error(e).to_string())?;
                for r in &page.rows {
                    if let Some(e) = decode::<IndicatorRow>(r)
                        .and_then(|i| entry_of(&i, feed, feed_tlp, r.meta.updated_at))
                    {
                        if out.len() >= limit {
                            return Ok(None);
                        }
                        out.push(e);
                    }
                }
                match page.next {
                    Some(next) if !page.rows.is_empty() => q.after = Some(next),
                    _ => return Ok(Some(out)),
                }
            }
        })
    }

    fn count(&self, feed: FeedId) -> BoxFuture<'_, Result<u64, String>> {
        Box::pin(async move {
            let conds = [
                Cond::Eq("feed_id".into(), SqlValue::Uuid(feed.uuid())),
                Cond::IsNull("withdrawn_at".into()),
            ];
            self.state
                .count_rows(IndicatorRow::TABLE, &conds, false)
                .await
                .map_err(|e| store_error(e).to_string())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(ms: i64) -> Timestamp {
        Timestamp::from_unix_millis(ms).unwrap()
    }

    #[test]
    fn indicator_types_map_to_contract_kinds_or_are_skipped() {
        let env = rsh_base::TestEnv::new(1_797_000_000_000, 1);
        let feed = FeedId::generate(&env);
        let mk = |t: &str, v: &str| IndicatorRow {
            id: rsh_core::ids::Id::generate(&env),
            feed_id: rsh_core::ids::Id::generate(&env),
            indicator_type: t.into(),
            value: v.into(),
            confidence: Some(0.9),
            first_published: ts(1_797_000_000_000),
            expires_at: None,
            withdrawn_at: None,
        };
        let sha = "f7f8d9c9935624879b4f6ce2b8dd1c45ab871898d7d92686b245e8f0e01b2ecf";
        let e = entry_of(
            &mk("sha256", sha),
            feed,
            Some(Tlp::Red),
            ts(1_797_000_001_000),
        )
        .unwrap();
        assert_eq!(e.kind, IndicatorKind::FileHash);
        assert_eq!(e.algorithm, Some(HashAlgorithm::Sha256));
        assert_eq!(e.key, format!("file_hash:sha256:{sha}"));
        assert_eq!(e.confidence, 90);
        assert_eq!(e.tlp, Some(Tlp::Red));
        assert!(e.expires > e.published_at);
        let ip = entry_of(&mk("ipv4", "203.0.113.50"), feed, None, ts(0)).unwrap();
        assert_eq!(ip.key, "address:203.0.113.50");
        assert!(entry_of(&mk("email", "a@example.test"), feed, None, ts(0)).is_none());
        assert!(entry_of(&mk("file_path", "/tmp/.x"), feed, None, ts(0)).is_none());
        let mut gone = mk("url", "http://203.0.113.50/x.sh");
        gone.withdrawn_at = Some(ts(1_797_000_002_000));
        assert!(entry_of(&gone, feed, None, ts(0)).is_none());
        let mut nan = mk("url", "http://203.0.113.50/x.sh");
        nan.confidence = Some(f64::NAN);
        assert_eq!(entry_of(&nan, feed, None, ts(0)).unwrap().confidence, 0);
    }
}
