//! The admin module's pipeline maintenance on the stores: roll-up rebuilds on the events store
//! (`EventStore::rebuild_rollups`) and the quarantine view on the `quarantines` rows
//! ([`DerivedRows::quarantines_by_code`], counts by [`DerivedRows::quarantine_codes`]).

use std::sync::Arc;

use rsh_base::BoxFuture;
use rsh_core::Timestamp;
use rsh_store::events::{EventStore, TimeRange};
use rsh_store::state::QuarantineRow;

use super::derived::DerivedRows;
use super::store_error;
use crate::modules::admin::pipeline::{PipelineMaintenance, QuarantineCode, QuarantineView};
use crate::store::StoreError;

/// [`PipelineMaintenance`] on the events store and the state store.
pub struct StorePipelineMaintenance {
    events: Arc<dyn EventStore>,
    derived: DerivedRows,
}

impl StorePipelineMaintenance {
    /// Over the stores the workers write.
    pub fn new(events: Arc<dyn EventStore>, derived: DerivedRows) -> Self {
        Self { events, derived }
    }
}

fn clip_opt(v: &Option<String>, max: usize) -> Option<String> {
    v.as_deref().map(|s| crate::error::clip(s, max))
}

fn view(r: QuarantineRow) -> QuarantineView {
    QuarantineView {
        quarantined_at: r.quarantined_at,
        stage: crate::error::clip(&r.stage, 64),
        code: crate::error::clip(&r.code, 128),
        detail: crate::error::clip(&r.detail, 1024),
        subject: clip_opt(&r.subject, 256),
        stream: clip_opt(&r.stream, 128),
        stream_sequence: r.stream_sequence.and_then(|s| u64::try_from(s).ok()),
        producer: clip_opt(&r.producer, 256),
        payload_sha256: crate::error::clip(&r.payload_sha256, 64),
        payload_len: u64::try_from(r.payload_len).unwrap_or(0),
    }
}

impl PipelineMaintenance for StorePipelineMaintenance {
    fn rebuild_rollups<'a>(
        &'a self,
        from: Timestamp,
        to: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            self.events
                .rebuild_rollups(&TimeRange::new(from, to))
                .await
                .map_err(store_error)
        })
    }

    fn quarantines<'a>(
        &'a self,
        code: Option<&'a str>,
        max: usize,
    ) -> BoxFuture<'a, Result<Vec<QuarantineView>, StoreError>> {
        Box::pin(async move {
            Ok(self
                .derived
                .quarantines_by_code(code, max)
                .await?
                .into_iter()
                .map(view)
                .collect())
        })
    }

    fn quarantine_codes<'a>(
        &'a self,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<QuarantineCode>, StoreError>> {
        Box::pin(async move {
            Ok(self
                .derived
                .quarantine_codes(limit)
                .await?
                .into_iter()
                .map(|(code, count)| QuarantineCode {
                    code: crate::error::clip(&code, 128),
                    count,
                })
                .collect())
        })
    }
}
