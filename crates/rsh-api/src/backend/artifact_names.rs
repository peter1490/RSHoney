//! The file an `art_` identifier names. Farm events identify files that way; case items and
//! retention go by digest, so the digest is read from the event that carries the identifier.

use std::sync::Arc;
use std::time::Duration;

use rsh_base::BoxFuture;
use rsh_core::ids::ArtifactId;
use rsh_core::{Sha256Digest, Timestamp};
use rsh_store::events::{EventStore, Filter, Order, SearchQuery, TimeRange, Value};

use crate::modules::cases::ports::ArtifactNames;

/// How far from the time in an identifier its event is looked for: a long transfer is dated
/// by when it started.
const AROUND: Duration = Duration::from_secs(7 * 86_400);

/// [`ArtifactNames`] over the events store.
pub struct EventArtifactNames {
    events: Arc<dyn EventStore>,
}

impl EventArtifactNames {
    /// Over `events`.
    pub fn new(events: Arc<dyn EventStore>) -> Self {
        Self { events }
    }
}

/// The digest of the file `event` carries.
fn digest(event: &rsh_core::Event) -> Option<Sha256Digest> {
    let object = event
        .rshoney
        .artifact
        .as_ref()
        .and_then(|a| a.object.as_ref())
        .and_then(|o| o.sha256.as_deref());
    let file = event
        .file
        .as_ref()
        .and_then(|f| f.hash.as_ref())
        .and_then(|h| h.sha256.as_deref());
    object
        .into_iter()
        .chain(file)
        .find_map(|s| Sha256Digest::parse(s).ok())
}

impl ArtifactNames for EventArtifactNames {
    fn digest_of(&self, id: ArtifactId) -> BoxFuture<'_, Result<Option<Sha256Digest>, String>> {
        Box::pin(async move {
            // The identifier says when it was made.
            let Some(at) = i64::try_from(id.timestamp_millis())
                .ok()
                .and_then(Timestamp::from_unix_millis)
            else {
                return Ok(None);
            };
            let (Some(from), Some(to)) = (at.checked_sub(AROUND), at.checked_add(AROUND)) else {
                return Ok(None);
            };
            let named = Filter::Eq {
                column: "rshoney_artifact_id".to_owned(),
                value: Value::String(id.to_string()),
            };
            let query = SearchQuery {
                range: TimeRange::new(from, to),
                filter: named,
                columns: Some(vec!["event_json".to_owned()]),
                order: Order::NewestFirst,
                limit: 10,
                after: None,
            };
            let page = self
                .events
                .search(&query)
                .await
                .map_err(|e| e.to_string())?;
            Ok(page
                .rows
                .iter()
                .filter_map(|r| r.event().ok())
                .find_map(|e| digest(&e)))
        })
    }
}
