//! Global search: one term, every place it can appear (sessions, actors, campaigns,
//! vulnerabilities, novelty candidates). The term is classified first (address, network,
//! identifier, digest, vulnerability or text) and turned into typed filter terms per catalog;
//! it never reaches a store as query text.

use std::net::IpAddr;

use rsh_core::{ActorId, AnyId, CampaignId, SessionId, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::app::Ctx;
use crate::error::{ApiError, Location};
use crate::ids::NoveltyCandidateId;
use crate::list::filter::{Filter, Predicate, Term};
use crate::list::{FieldSet, ListQuery, SortSpec};
use crate::macros::api_enum;
use crate::modules::actors::store::{ClusterPort, actor_fields, campaign_fields};
use crate::modules::exploits::model::vuln_ok;
use crate::modules::exploits::novelty::{NoveltyQueue, novelty_fields};
use crate::modules::exploits::stats::{ExploitStats, exploit_fields};
use crate::modules::sessions::model::{SessionStore, SessionSummary, session_fields};

/// Parameters of the global search.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GlobalSearch {
    /// The term (1–256 characters): an address, a network, an identifier, a hash, a
    /// vulnerability or free text.
    pub q: String,
    /// Hits per kind, 1–50 (default 10).
    #[serde(default)]
    #[schemars(range(min = 1, max = 50))]
    pub limit: Option<u32>,
}

api_enum! {
    /// How the term was read.
    pub enum TermKind {
        /// An IP address.
        Address => "address",
        /// An IP network (CIDR).
        Network => "network",
        /// A typed identifier (`ses_…`, `act_…`, `cmp_…`, `nov_…`, `dcy_…`).
        Identifier => "identifier",
        /// A hex digest (MD5, SHA-1, SHA-256).
        Digest => "digest",
        /// A vulnerability identifier (`CVE-…`).
        Vulnerability => "vulnerability",
        /// Free text.
        Text => "text",
    }
}

api_enum! {
    /// Kind of a hit.
    pub enum HitKind {
        /// A session.
        Session => "session",
        /// An actor.
        Actor => "actor",
        /// A campaign.
        Campaign => "campaign",
        /// A vulnerability seen on the decoys.
        Exploit => "exploit",
        /// A novelty candidate.
        NoveltyCandidate => "novelty_candidate",
    }
}

/// One hit.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct SearchHit {
    /// Identifier of the object.
    pub id: String,
    /// One line describing it.
    pub title: String,
    /// When (start, last seen).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub at: Option<Timestamp>,
    /// API path of the object.
    pub href: String,
}

/// Hits of one kind.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct SearchGroup {
    /// Kind.
    pub kind: HitKind,
    /// Matching objects, when the store knows.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total: Option<u64>,
    /// Hits (at most `limit`).
    pub hits: Vec<SearchHit>,
}

/// The answer of the global search.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct SearchResults {
    /// The term, trimmed.
    pub q: String,
    /// How it was read.
    pub interpreted_as: TermKind,
    /// Hits, by kind (kinds without hits are left out).
    pub groups: Vec<SearchGroup>,
    /// Kinds that could not be searched (store unavailable).
    pub unavailable: Vec<HitKind>,
}

/// Longest term, characters.
pub const MAX_TERM: usize = 256;

enum Parsed {
    Address(IpAddr),
    Network(IpAddr, u8),
    Id(String),
    Digest(String),
    Vuln(String),
    Text(String),
}

fn is_cve(t: &str) -> bool {
    let up = t.to_ascii_uppercase();
    let mut parts = up.splitn(3, '-');
    matches!(
        (parts.next(), parts.next(), parts.next()),
        (Some("CVE"), Some(y), Some(n))
            if y.len() == 4
                && y.bytes().all(|b| b.is_ascii_digit())
                && (4..=12).contains(&n.len())
                && n.bytes().all(|b| b.is_ascii_digit())
    )
}

fn parse(term: &str) -> Parsed {
    if let Ok(ip) = term.parse::<IpAddr>() {
        return Parsed::Address(ip);
    }
    if let Some((net, len)) = term.split_once('/')
        && let (Ok(ip), Ok(len)) = (net.parse::<IpAddr>(), len.parse::<u8>())
        && len <= if ip.is_ipv4() { 32 } else { 128 }
    {
        return Parsed::Network(ip, len);
    }
    if term.parse::<AnyId>().is_ok() || term.parse::<NoveltyCandidateId>().is_ok() {
        return Parsed::Id(term.to_owned());
    }
    if matches!(term.len(), 32 | 40 | 64) && term.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Parsed::Digest(term.to_ascii_lowercase());
    }
    if is_cve(term) {
        return Parsed::Vuln(term.to_ascii_uppercase());
    }
    Parsed::Text(term.to_lowercase())
}

fn term(set: &FieldSet, name: &str, predicate: Predicate) -> Option<Filter> {
    set.get(name).map(|(i, _)| {
        Filter::Term(Term {
            field: Some(i),
            predicate,
        })
    })
}

fn free(text: &str) -> Filter {
    Filter::Term(Term {
        field: None,
        predicate: Predicate::Contains(text.to_owned()),
    })
}

fn query(set: &'static FieldSet, filter: Option<Filter>, sort: &str, limit: usize) -> ListQuery {
    let mut q = ListQuery::all(set, limit);
    q.filter = filter;
    if let Ok(s) = SortSpec::parse(sort, set) {
        q.sort = s;
    }
    q
}

fn session_hit(s: &SessionSummary) -> SearchHit {
    let mut title = format!("{} session", s.protocol.as_deref().unwrap_or("unknown"));
    if let Some(ip) = s.source_ip {
        title.push_str(&format!(" from {ip}"));
    }
    if !s.vulns.is_empty() {
        title.push_str(&format!(" ({})", s.vulns.join(", ")));
    }
    SearchHit {
        id: s.id.to_string(),
        title: crate::error::clip(&title, 200),
        at: Some(s.started_at),
        href: format!("/api/v1/sessions/{}", s.id),
    }
}

struct Search<'a> {
    ctx: &'a Ctx,
    limit: usize,
    groups: Vec<SearchGroup>,
    unavailable: Vec<HitKind>,
}

impl Search<'_> {
    fn push(&mut self, kind: HitKind, total: Option<u64>, hits: Vec<SearchHit>) {
        if hits.is_empty() {
            return;
        }
        self.groups.push(SearchGroup { kind, total, hits });
    }

    fn fail(&mut self, kind: HitKind) {
        if !self.unavailable.contains(&kind) {
            self.unavailable.push(kind);
        }
    }

    async fn sessions(&mut self, filter: Option<Filter>) {
        if filter.is_none() {
            return;
        }
        let q = query(session_fields(), filter, "-started_at", self.limit);
        let Ok(store) = self.ctx.port::<dyn SessionStore>() else {
            return self.fail(HitKind::Session);
        };
        match store.search(&q).await {
            Ok(p) => self.push(
                HitKind::Session,
                p.total,
                p.items.iter().map(session_hit).collect(),
            ),
            Err(_) => self.fail(HitKind::Session),
        }
    }

    async fn session(&mut self, id: SessionId) {
        let Ok(store) = self.ctx.port::<dyn SessionStore>() else {
            return self.fail(HitKind::Session);
        };
        match store.get(id, 0).await {
            Ok(Some((r, _))) => self.push(HitKind::Session, Some(1), vec![session_hit(&r.summary)]),
            Ok(None) => {}
            Err(_) => self.fail(HitKind::Session),
        }
    }

    async fn actors(&mut self, filter: Option<Filter>) {
        if filter.is_none() {
            return;
        }
        let q = query(actor_fields(), filter, "-last_seen", self.limit);
        let Ok(port) = self.ctx.port::<dyn ClusterPort>() else {
            return self.fail(HitKind::Actor);
        };
        match port.list_actors(&q, false).await {
            Ok(p) => {
                let hits = p
                    .items
                    .iter()
                    .map(|a| SearchHit {
                        id: a.id.to_string(),
                        title: crate::error::clip(
                            &format!(
                                "{} ({} sources)",
                                a.name.clone().unwrap_or_else(|| a.id.to_string()),
                                a.source_count
                            ),
                            200,
                        ),
                        at: a.last_seen,
                        href: format!("/api/v1/actors/{}", a.id),
                    })
                    .collect();
                self.push(HitKind::Actor, p.total, hits);
            }
            Err(_) => self.fail(HitKind::Actor),
        }
    }

    async fn actor(&mut self, id: ActorId) {
        let Ok(port) = self.ctx.port::<dyn ClusterPort>() else {
            return self.fail(HitKind::Actor);
        };
        match port.actor(id).await {
            Ok(Some(a)) => self.push(
                HitKind::Actor,
                Some(1),
                vec![SearchHit {
                    id: id.to_string(),
                    title: crate::error::clip(
                        &format!(
                            "{} ({}, {} sources)",
                            a.summary.name.clone().unwrap_or_else(|| id.to_string()),
                            a.summary.status,
                            a.summary.source_count
                        ),
                        200,
                    ),
                    at: a.summary.last_seen,
                    href: format!("/api/v1/actors/{id}"),
                }],
            ),
            Ok(None) => {}
            Err(_) => self.fail(HitKind::Actor),
        }
    }

    async fn campaigns(&mut self, filter: Option<Filter>, one: Option<CampaignId>) {
        let Ok(port) = self.ctx.port::<dyn ClusterPort>() else {
            return self.fail(HitKind::Campaign);
        };
        let rows = match one {
            Some(id) => port
                .campaign(id)
                .await
                .map(|c| (c.map(|c| vec![c.summary]).unwrap_or_default(), None)),
            None if filter.is_some() => port
                .list_campaigns(&query(campaign_fields(), filter, "-last_seen", self.limit))
                .await
                .map(|p| (p.items, p.total)),
            None => return,
        };
        match rows {
            Ok((items, total)) => {
                let hits = items
                    .iter()
                    .map(|c| {
                        let themes: Vec<&str> = c.themes.iter().map(|t| t.value.as_str()).collect();
                        SearchHit {
                            id: c.id.to_string(),
                            title: crate::error::clip(
                                &format!(
                                    "campaign around {} ({} actors{})",
                                    if themes.is_empty() {
                                        "unknown themes".to_owned()
                                    } else {
                                        themes.join(", ")
                                    },
                                    c.actor_count,
                                    if c.ongoing { ", ongoing" } else { "" }
                                ),
                                200,
                            ),
                            at: Some(c.last_seen),
                            href: format!("/api/v1/campaigns/{}", c.id),
                        }
                    })
                    .collect();
                let total = total.or(Some(u64::try_from(items.len()).unwrap_or(u64::MAX)));
                self.push(HitKind::Campaign, total, hits);
            }
            Err(_) => self.fail(HitKind::Campaign),
        }
    }

    async fn exploits(&mut self, filter: Option<Filter>) {
        if filter.is_none() {
            return;
        }
        let Ok(port) = self.ctx.port::<dyn ExploitStats>() else {
            return self.fail(HitKind::Exploit);
        };
        match port
            .list(&query(exploit_fields(), filter, "-last_seen", self.limit))
            .await
        {
            Ok(p) => {
                let hits = p
                    .items
                    .iter()
                    .map(|e| SearchHit {
                        id: e.vuln.clone(),
                        title: crate::error::clip(
                            &match &e.title {
                                Some(t) => format!("{}: {t} ({} sessions)", e.vuln, e.sessions),
                                None => format!("{} ({} sessions)", e.vuln, e.sessions),
                            },
                            200,
                        ),
                        at: Some(e.last_seen),
                        href: format!("/api/v1/exploits/{}", e.vuln),
                    })
                    .collect();
                self.push(HitKind::Exploit, p.total, hits);
            }
            Err(_) => self.fail(HitKind::Exploit),
        }
    }

    async fn novelty(&mut self, filter: Option<Filter>, one: Option<NoveltyCandidateId>) {
        let Ok(port) = self.ctx.port::<dyn NoveltyQueue>() else {
            return self.fail(HitKind::NoveltyCandidate);
        };
        let rows = match one {
            Some(id) => port
                .get(id)
                .await
                .map(|c| (c.map(|c| vec![c.summary]).unwrap_or_default(), None)),
            None if filter.is_some() => port
                .list(&query(novelty_fields(), filter, "-score", self.limit), true)
                .await
                .map(|p| (p.items, p.total)),
            None => return,
        };
        match rows {
            Ok((items, total)) => {
                let hits = items
                    .iter()
                    .map(|c| SearchHit {
                        id: c.id.to_string(),
                        title: crate::error::clip(
                            &format!("{} [{}, score {:.0}]", c.template_text, c.state, c.score),
                            200,
                        ),
                        at: Some(c.last_seen),
                        href: format!("/api/v1/novelty/{}", c.id),
                    })
                    .collect();
                let total = total.or(Some(u64::try_from(items.len()).unwrap_or(u64::MAX)));
                self.push(HitKind::NoveltyCandidate, total, hits);
            }
            Err(_) => self.fail(HitKind::NoveltyCandidate),
        }
    }
}

/// Validates the term: 1–256 characters once trimmed, no control characters.
pub fn check_term(q: &str) -> Result<String, ApiError> {
    let t = q.trim();
    let n = t.chars().count();
    if n == 0 || n > MAX_TERM || t.chars().any(char::is_control) {
        return Err(ApiError::invalid_param(
            Location::Query,
            "q",
            "1 to 256 characters without control characters",
        ));
    }
    Ok(t.to_owned())
}

/// Runs a global search.
pub async fn run(ctx: &Ctx, params: GlobalSearch) -> Result<SearchResults, ApiError> {
    let q = check_term(&params.q)?;
    let limit = match params.limit {
        None => 10,
        Some(n @ 1..=50) => usize::try_from(n).unwrap_or(10),
        Some(_) => {
            return Err(ApiError::invalid_param(Location::Query, "limit", "1 to 50"));
        }
    };
    let mut s = Search {
        ctx,
        limit,
        groups: Vec::new(),
        unavailable: Vec::new(),
    };
    let sessions = session_fields();
    let interpreted_as = match parse(&q) {
        Parsed::Address(ip) => {
            s.sessions(term(sessions, "source.ip", Predicate::Ip(ip)))
                .await;
            s.actors(term(actor_fields(), "address", Predicate::Ip(ip)))
                .await;
            s.novelty(
                term(
                    novelty_fields(),
                    "source",
                    Predicate::Equals(ip.to_string().to_lowercase()),
                ),
                None,
            )
            .await;
            TermKind::Address
        }
        Parsed::Network(ip, len) => {
            s.sessions(term(sessions, "source.ip", Predicate::Cidr(ip, len)))
                .await;
            s.actors(term(actor_fields(), "address", Predicate::Cidr(ip, len)))
                .await;
            TermKind::Network
        }
        Parsed::Id(id) => {
            let lower = id.to_lowercase();
            if let Ok(sid) = id.parse::<SessionId>() {
                s.session(sid).await;
            } else if let Ok(aid) = id.parse::<ActorId>() {
                s.actor(aid).await;
                s.sessions(term(sessions, "actor", Predicate::Equals(lower)))
                    .await;
            } else if let Ok(cid) = id.parse::<CampaignId>() {
                s.campaigns(None, Some(cid)).await;
            } else if let Ok(nid) = id.parse::<NoveltyCandidateId>() {
                s.novelty(None, Some(nid)).await;
            } else if lower.starts_with("dcy_") {
                s.sessions(term(sessions, "decoy", Predicate::Equals(lower)))
                    .await;
            }
            TermKind::Identifier
        }
        Parsed::Digest(hex) => {
            let terms: Vec<Filter> = sessions
                .fields
                .iter()
                .enumerate()
                // File and payload digests (`event.related.hash`, …); never a credential's
                // keyed secret hash.
                .filter(|(_, f)| f.name.contains("hash") && !f.name.contains("secret"))
                .map(|(i, _)| {
                    Filter::Term(Term {
                        field: Some(i),
                        predicate: Predicate::Equals(hex.clone()),
                    })
                })
                .collect();
            if !terms.is_empty() {
                s.sessions(Some(Filter::Or(terms))).await;
            }
            TermKind::Digest
        }
        Parsed::Vuln(v) => {
            let lower = v.to_lowercase();
            s.exploits(term(
                exploit_fields(),
                "vuln",
                Predicate::Equals(lower.clone()),
            ))
            .await;
            s.sessions(term(sessions, "vuln", Predicate::Equals(lower.clone())))
                .await;
            s.actors(term(
                actor_fields(),
                "vuln",
                Predicate::Equals(lower.clone()),
            ))
            .await;
            s.campaigns(
                term(campaign_fields(), "vuln", Predicate::Equals(lower)),
                None,
            )
            .await;
            TermKind::Vulnerability
        }
        Parsed::Text(text) => {
            s.actors(Some(free(&text))).await;
            s.campaigns(Some(free(&text)), None).await;
            s.exploits(Some(free(&text))).await;
            if vuln_ok(&q) {
                // A pack's own identifier (`rsh:product.flaw`) is a keyword, not free text.
                s.exploits(term(
                    exploit_fields(),
                    "vuln",
                    Predicate::Equals(text.clone()),
                ))
                .await;
                dedup_exploits(&mut s.groups);
            }
            s.novelty(Some(free(&text)), None).await;
            s.sessions(Some(free(&text))).await;
            TermKind::Text
        }
    };
    Ok(SearchResults {
        q,
        interpreted_as,
        groups: s.groups,
        unavailable: s.unavailable,
    })
}

/// Merges two exploit groups (free text and exact identifier) into one.
fn dedup_exploits(groups: &mut Vec<SearchGroup>) {
    let mut seen = std::collections::BTreeSet::new();
    let mut merged: Option<SearchGroup> = None;
    groups.retain(|g| {
        if g.kind != HitKind::Exploit {
            return true;
        }
        let m = merged.get_or_insert_with(|| SearchGroup {
            kind: HitKind::Exploit,
            total: None,
            hits: Vec::new(),
        });
        for h in &g.hits {
            if seen.insert(h.id.clone()) {
                m.hits.push(h.clone());
            }
        }
        m.total = Some(m.total.unwrap_or(0).max(g.total.unwrap_or(0)));
        false
    });
    if let Some(m) = merged {
        groups.push(m);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies() {
        assert!(matches!(parse("203.0.113.5"), Parsed::Address(_)));
        assert!(matches!(parse("2001:db8::1"), Parsed::Address(_)));
        assert!(matches!(parse("203.0.113.0/24"), Parsed::Network(_, 24)));
        assert!(matches!(parse("203.0.113.0/33"), Parsed::Text(_)));
        assert!(matches!(parse("cve-2099-0001"), Parsed::Vuln(v) if v == "CVE-2099-0001"));
        assert!(matches!(parse(&"a".repeat(64)), Parsed::Digest(_)));
        assert!(matches!(parse("webshell"), Parsed::Text(_)));
        assert!(check_term("  ").is_err());
        assert!(check_term("a\u{7}").is_err());
        assert!(check_term(&"x".repeat(257)).is_err());
        assert_eq!(check_term(" x ").unwrap(), "x");
    }
}
