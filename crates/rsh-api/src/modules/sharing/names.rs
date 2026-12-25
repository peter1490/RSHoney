//! The names in what a partner receives that could tell them which platform produced it.
//!
//! STIX has no object type for a client fingerprint, so the patterns name a custom one. A new
//! installation gets a neutral name. An installation whose feeds were served under the
//! platform's own name keeps it: a partner matches on the pattern, and an indicator it holds
//! must not change under it. The name is recorded when it is first decided and stays, unless
//! the deployment sets one (`[taxii] fingerprint_object_type`). The server decides it as it
//! starts ([`settle`]): a new installation has no feed then, while the pipeline's feeds of an
//! old one are there.

use rsh_core::Timestamp;
use serde::{Deserialize, Serialize};

use super::model::{Feed, FeedFormat};
use super::ports::PipelineFeeds;
use super::taxii::TaxiiMount;
use crate::app::{AppState, Ctx};
use crate::error::{ApiError, ErrorCode};
use crate::store::{Repository, StoreError};

/// The object type earlier versions wrote.
pub const LEGACY_FINGERPRINT_TYPE: &str = "x-rshoney-client-fingerprint";
/// The object type of a new installation.
pub const NEUTRAL_FINGERPRINT_TYPE: &str = "x-client-fingerprint";

/// The repository's one record.
const KEY: &str = "current";

/// What this installation calls things towards partners.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartnerNames {
    /// STIX object type of client fingerprints.
    pub fingerprint_type: String,
    /// When it was decided.
    pub since: Timestamp,
}

/// Whether `name` can be a custom STIX object type: `x-`, then lowercase letters, digits and
/// hyphens, 3 to 250 characters in all.
pub fn valid_object_type(name: &str) -> bool {
    (3..=250).contains(&name.len())
        && name.starts_with("x-")
        && !name.ends_with('-')
        && !name.contains("--")
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The object type of client fingerprints: `configured`, else the recorded one, else the one
/// decided now (and recorded).
///
/// Call it before storing a first feed: a feed already stored is what says that this
/// installation served feeds before the name was recorded.
pub(super) async fn fingerprint_type(
    ctx: &Ctx,
    configured: Option<&str>,
) -> Result<String, ApiError> {
    match configured {
        Some(name) => Ok(name.to_owned()),
        None => recorded(&ctx.state).await,
    }
}

/// Records the name of an installation that has none yet, unless the deployment sets one.
/// Cheap once recorded; a store that does not answer is tried again at the next call.
pub(crate) async fn settle(state: &AppState) {
    let configured = state
        .port::<TaxiiMount>()
        .is_some_and(|m| m.fingerprint_type().is_some());
    if !configured
        && state.port::<dyn Repository<PartnerNames>>().is_some()
        && let Err(e) = recorded(state).await
    {
        tracing::warn!(error = %e, "partner names are not recorded yet");
    }
}

/// The recorded object type, decided and recorded first when there is none.
async fn recorded(state: &AppState) -> Result<String, ApiError> {
    let missing = || ApiError::new(ErrorCode::NotConfigured);
    let repo = state
        .port::<dyn Repository<PartnerNames>>()
        .ok_or_else(missing)?;
    if let Some(v) = repo.get(KEY).await? {
        return Ok(v.value.fingerprint_type);
    }
    // Feeds the workers keep for their own use (format `internal`, read as JSON lines) were
    // never served as STIX.
    let feeds = state.port::<dyn Repository<Feed>>().ok_or_else(missing)?;
    let pipeline = match state.port::<dyn PipelineFeeds>() {
        Some(p) => p
            .feeds()
            .await
            .map_err(|e| ApiError::unavailable().detail(e))?,
        None => Vec::new(),
    };
    let served_before =
        !feeds.scan(1).await?.is_empty() || pipeline.iter().any(|f| f.format == FeedFormat::Stix);
    let names = PartnerNames {
        fingerprint_type: if served_before {
            LEGACY_FINGERPRINT_TYPE
        } else {
            NEUTRAL_FINGERPRINT_TYPE
        }
        .to_owned(),
        since: state.now(),
    };
    match repo.insert(KEY, names.clone()).await {
        Ok(_) => Ok(names.fingerprint_type),
        Err(StoreError::AlreadyExists) => Ok(repo
            .get(KEY)
            .await?
            .map_or(names.fingerprint_type, |v| v.value.fingerprint_type)),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_types_are_custom_and_well_formed() {
        for good in [
            LEGACY_FINGERPRINT_TYPE,
            NEUTRAL_FINGERPRINT_TYPE,
            "x-a",
            "x-acme-fp2",
        ] {
            assert!(valid_object_type(good), "{good}");
        }
        for bad in [
            "",
            "x-",
            "ipv4-addr",
            "x-A",
            "x-a b",
            "x-a'",
            "x-a:",
            "x--a",
            "x-a-",
            "x-a]",
        ] {
            assert!(!valid_object_type(bad), "{bad}");
        }
    }

    proptest::proptest! {
        #[test]
        fn a_valid_type_never_breaks_a_pattern(name in "\\PC{0,40}") {
            if valid_object_type(&name) {
                let p = format!("[{name}:value = 'a']");
                proptest::prop_assert!(rsh_publish::format::stix::pattern_well_formed(&p), "{p}");
            }
        }
    }
}
