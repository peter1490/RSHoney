//! `rsh-enrich` — context for every source address (plan 06 §3, Enrich stage).
//!
//! Input: an IP address and optionally a reverse-DNS name already known to the caller.
//! Output: a [`SourceContext`] — geography, network owner, network class flags, reverse DNS
//! with forward confirmation, provider facts, list and allow-list membership, and a
//! provenance record (source and age) for every populated field.
//!
//! Sources, cheapest first:
//!
//! 1. Local MaxMind-format databases ([`mmdb`]), hot-reloaded when their files change.
//! 2. Named address and ASN lists ([`lists`], [`listfmt`]) on a longest-prefix-match engine
//!    ([`prefix`]): hosting, VPN, proxy, Tor, research scanners, CDNs, shared egress, our own
//!    networks and tooling, allow-lists.
//! 3. Reverse DNS with forward confirmation ([`rdns`]) and name pattern rules.
//! 4. Reputation and intelligence providers ([`provider`]), off by default, behind rate
//!    limits, quotas, timeouts and a circuit breaker; never called for our own ranges or
//!    non-public addresses, and sent nothing but the address.
//!
//! [`Enricher::enrich_fast`] answers immediately from local data and caches;
//! [`Enricher::enrich_full`] also waits for reverse DNS and providers within a deadline.
//! Lookups are cached ([`cache`]) with per-source lifetimes and negative caching, and
//! coalesced so that a burst from one address triggers one lookup.
#![forbid(unsafe_code)]

pub mod asndb;
pub mod cache;
pub mod context;
mod enricher;
pub mod listfmt;
pub mod lists;
pub mod mmdb;
pub mod prefix;
pub mod provider;
pub mod rdns;
#[cfg(feature = "system-resolver")]
pub mod rdns_system;
pub mod refresh;
pub mod retry;
pub mod special;
mod timeutil;

pub use asndb::AsnPrefixes;
pub use cache::{CacheStore, CacheStoreError, MemoryCacheStore};
pub use context::{
    ClassEvidence, Depth, Geo, NetworkClasses, NetworkOwner, Provenance, ProviderFactRecord,
    ProviderState, ProviderStatus, RdnsStatus, ReverseDns, SourceContext, SourceKind, SourceRef,
};
#[cfg(feature = "http-provider")]
pub use enricher::HttpProviderEntry;
pub use enricher::{
    CacheConfig, EnrichConfig, EnrichError, Enricher, EnricherBuilder, ProvidersConfig,
};
pub use listfmt::ListLine;
pub use lists::{ListClass, ListEngine, ListHit, ListMatch, ListMeta, NetList};
pub use mmdb::{MmdbConfig, MmdbDatabase};
pub use provider::{
    Classification, MockProvider, PrivacyConfig, Provider, ProviderAnswer, ProviderError,
    ProviderFacts, ProviderPolicy, SkipReason,
};
pub use rdns::{MockResolver, NameRule, RdnsConfig, ResolveError, Resolver};
pub use refresh::{
    FetchError, FetchRequest, FetchResponse, ListFetcher, ListRefresher, RefreshOutcome,
    RefreshReport, RefreshSpec, RefreshState,
};
pub use retry::{
    PendingRetry, RETRY_SNAPSHOT_VERSION, RetryConfig, RetryRestore, RetrySnapshot, RetryStats,
};
