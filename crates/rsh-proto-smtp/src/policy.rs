//! Recipient decisions: what drives user enumeration and relay behaviour.

use std::net::IpAddr;

use rsh_base::{BoxFuture, ConnInfo};
use serde::{Deserialize, Serialize};

use crate::persona::SmtpPersona;
use crate::sink::MailParam;

/// Verdict on one recipient.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecipientDecision {
    /// The mailbox exists (or the persona accepts it).
    Accept,
    /// Local domain, unknown user.
    RejectUnknown,
    /// Not a local domain and relaying is not allowed.
    RejectRelay,
}

/// Why the engine is asking.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueryPurpose {
    /// RCPT TO.
    Rcpt,
    /// VRFY.
    Vrfy,
    /// EXPN.
    Expn,
}

/// One recipient question.
#[derive(Clone, Copy, Debug)]
pub struct RecipientQuery<'a> {
    /// The connection.
    pub conn: &'a ConnInfo,
    /// The persona being served.
    pub persona: &'a SmtpPersona,
    /// The address, without brackets (`postmaster` may have no domain).
    pub address: &'a str,
    /// The current reverse path, for RCPT.
    pub sender: Option<&'a str>,
    /// Who the client counts as: the principal of a successful AUTH, or a login claimed by
    /// XCLIENT where the persona counts it.
    pub authenticated_as: Option<&'a str>,
    /// The client address to decide on: the peer, or the one XCLIENT claimed where the persona
    /// lets claims act. `None`: the claim says it is unknown.
    pub client_address: Option<IpAddr>,
    /// Everything XCLIENT has claimed, one entry per attribute. Unverified.
    pub xclient: &'a [MailParam],
    /// The XFORWARD claims for the current message. Unverified.
    pub xforward: &'a [MailParam],
    /// RCPT, VRFY or EXPN.
    pub purpose: QueryPurpose,
}

/// Decides each recipient. Supplied by the caller; [`PersonaRecipientPolicy`] is the default.
pub trait RecipientPolicy: Send + Sync + 'static {
    /// Verdict for `query`.
    fn check<'a>(&'a self, query: RecipientQuery<'a>) -> BoxFuture<'a, RecipientDecision>;
}

/// Default policy from the persona's [`crate::persona::RecipientDirectory`]: recipients in
/// the persona's domains are accepted (only listed users when a user list is given),
/// `postmaster` always exists, anything else is relay unless the client is in one of the
/// relay networks, or authenticated and the persona allows authenticated relay.
#[derive(Clone, Copy, Debug, Default)]
pub struct PersonaRecipientPolicy;

impl PersonaRecipientPolicy {
    /// The decision, synchronously.
    pub fn decide(query: &RecipientQuery<'_>) -> RecipientDecision {
        let dir = &query.persona.recipients;
        let relay = || {
            let trusted = query
                .client_address
                .is_some_and(|ip| dir.relay_networks.iter().any(|n| n.contains(&ip)));
            if trusted || (query.authenticated_as.is_some() && dir.relay_for_authenticated) {
                RecipientDecision::Accept
            } else {
                RecipientDecision::RejectRelay
            }
        };
        let (local, domain) = match query.address.rsplit_once('@') {
            Some((l, d)) => (l, Some(d)),
            None => (query.address, None),
        };
        if dir.routing_is_relay && local.contains(['%', '!', '@']) {
            return relay();
        }
        if local.eq_ignore_ascii_case("postmaster") && domain.is_none_or(|d| is_local(dir, d)) {
            return RecipientDecision::Accept;
        }
        match domain {
            None if !dir.bare_local_is_local => return RecipientDecision::RejectUnknown,
            None => {}
            Some(d) if !is_local(dir, d) => return relay(),
            Some(_) => {}
        }
        let user = match dir.delimiter.as_deref() {
            Some(sep) if !sep.is_empty() => local.split_once(sep).map_or(local, |(u, _)| u),
            _ => local,
        };
        match &dir.users {
            None => RecipientDecision::Accept,
            Some(users)
                if users
                    .iter()
                    .any(|u| u.eq_ignore_ascii_case(user) || u.eq_ignore_ascii_case(local)) =>
            {
                RecipientDecision::Accept
            }
            Some(_) => RecipientDecision::RejectUnknown,
        }
    }
}

fn is_local(dir: &crate::persona::RecipientDirectory, domain: &str) -> bool {
    let d = domain.trim_end_matches('.');
    dir.domains
        .iter()
        .any(|x| x.trim_end_matches('.').eq_ignore_ascii_case(d))
}

impl RecipientPolicy for PersonaRecipientPolicy {
    fn check<'a>(&'a self, query: RecipientQuery<'a>) -> BoxFuture<'a, RecipientDecision> {
        let d = Self::decide(&query);
        Box::pin(async move { d })
    }
}
