//! Recipient decisions: what drives user enumeration and relay behaviour.

use std::net::{IpAddr, Ipv4Addr};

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
        let is_local = |domain: &str| is_own_domain(dir, domain, query.conn.local.ip());
        // Trailing `@`s name nothing.
        let mut address = query.address.trim_end_matches('@');
        let resolved;
        if dir.resolve_routing {
            let Some(to) = resolve_route(address, is_local) else {
                return relay();
            };
            resolved = to;
            address = &resolved;
        }
        let (local, domain) = match address.rsplit_once('@') {
            Some((l, d)) => (l, Some(d)),
            None => (address, None),
        };
        // What is still routed after resolution goes elsewhere.
        if (dir.routing_is_relay && !dir.resolve_routing && local.contains(['%', '!', '@']))
            || (dir.resolve_routing && local.contains('@'))
        {
            return relay();
        }
        // Without a domain the local part is empty only where a route was all there was.
        if local.is_empty() && dir.empty_local_part_exists && domain.is_none_or(is_local) {
            return RecipientDecision::Accept;
        }
        if local.eq_ignore_ascii_case("postmaster") && domain.is_none_or(is_local) {
            return RecipientDecision::Accept;
        }
        match domain {
            None if !dir.bare_local_is_local => return RecipientDecision::RejectUnknown,
            None => {}
            Some(d) if !is_local(d) => return relay(),
            Some(_) => {}
        }
        if dir
            .unextended_users
            .iter()
            .any(|u| u.eq_ignore_ascii_case(local))
        {
            return RecipientDecision::Accept;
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

/// Whether mail for `domain` stays on the server, which `own` is an address of.
pub(crate) fn is_own_domain(
    dir: &crate::persona::RecipientDirectory,
    domain: &str,
    own: IpAddr,
) -> bool {
    is_local(dir, domain) || (dir.own_address_literals && is_own_literal(domain, own))
}

/// Where the routing operators of `address` lead: a local domain at the end is taken off and
/// what is left read again, `site!user` as `user@site` (at the first `!`) before `user%host`
/// as `user@host` (at the last `%`). The result keeps the last local domain taken off, so it
/// is `local@domain` or a bare local part; an `@` left in the local part means it still goes
/// elsewhere. `None` where an operator names no domain (`user!`'s opposite, `!user`,
/// `user%`), which Postfix calls a bad address.
pub(crate) fn resolve_route(address: &str, is_local: impl Fn(&str) -> bool) -> Option<String> {
    // Source routes still in front of the address (the parser takes off one) do not count.
    let mut address = address;
    while let Some((_, after)) = address.strip_prefix('@').and_then(|a| a.split_once(':')) {
        address = after;
    }
    let mut rest = address.to_owned();
    let mut saved: Option<String> = None;
    // Every pass takes off a domain or an operator.
    for _ in 0..=address.len() {
        if let Some((left, domain)) = rest.rsplit_once('@') {
            if !is_local(domain) {
                break;
            }
            saved = Some(domain.to_owned());
            rest = left.trim_end_matches('@').to_owned();
            continue;
        }
        let swapped = match rest.split_once('!') {
            Some((site, user)) => Some((user, site)),
            None => rest.rsplit_once('%'),
        };
        let Some((user, host)) = swapped else { break };
        if host.is_empty() {
            // `user@`: only another operator keeps it going.
            if !user.contains(['!', '%', '@']) {
                return None;
            }
            rest = user.to_owned();
        } else {
            rest = format!("{user}@{host}");
        }
    }
    Some(match saved {
        Some(domain) if !rest.contains('@') => format!("{rest}@{domain}"),
        _ => rest,
    })
}

fn is_local(dir: &crate::persona::RecipientDirectory, domain: &str) -> bool {
    let d = domain.trim_end_matches('.');
    dir.domains
        .iter()
        .any(|x| x.trim_end_matches('.').eq_ignore_ascii_case(d))
}

/// Whether `domain` is an address literal for the server's own address or `127.0.0.1`.
fn is_own_literal(domain: &str, own: IpAddr) -> bool {
    // One final dot is taken off a literal as off a name.
    let domain = domain.strip_suffix('.').unwrap_or(domain);
    let Some(literal) = domain.strip_prefix('[').and_then(|d| d.strip_suffix(']')) else {
        return false;
    };
    let literal = literal
        .split_at_checked(5)
        .filter(|(tag, _)| tag.eq_ignore_ascii_case("IPv6:"))
        .map_or(literal, |(_, rest)| rest);
    crate::address::ipv4_of_c(literal)
        .map(IpAddr::V4)
        .or_else(|| literal.parse::<IpAddr>().ok())
        .is_some_and(|ip| ip == own || ip == IpAddr::V4(Ipv4Addr::LOCALHOST))
}

impl RecipientPolicy for PersonaRecipientPolicy {
    fn check<'a>(&'a self, query: RecipientQuery<'a>) -> BoxFuture<'a, RecipientDecision> {
        let d = Self::decide(&query);
        Box::pin(async move { d })
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::resolve_route;

    fn here(domain: &str) -> bool {
        domain.eq_ignore_ascii_case("example.org") || domain == "localhost"
    }

    /// Routes behind the first (`addr-route-chains`).
    #[test]
    fn routes_still_in_front_do_not_count() {
        for (address, to) in [
            ("@b:jsmith@example.org", "jsmith@example.org"),
            ("@b:@c:jsmith@example.org", "jsmith@example.org"),
            ("@b:u@other.example", "u@other.example"),
            ("@b:", ""),
            ("@b", "@b"),
            (":u@other.example", ":u@other.example"),
        ] {
            assert_eq!(
                resolve_route(address, here).as_deref(),
                Some(to),
                "{address}"
            );
        }
    }

    /// The answers of the reference (`addr-routing-*`), as the address they lead to.
    #[test]
    fn routing_leads_where_the_reference_takes_it() {
        for (address, to) in [
            ("jsmith%example.org@localhost", Some("jsmith@example.org")),
            ("jsmith%other@localhost", Some("jsmith@other")),
            ("a%b%example.org@localhost", Some("a@b")),
            ("jsmith%example.org%@localhost", Some("jsmith@example.org")),
            ("jsmith%example.org", Some("jsmith@example.org")),
            ("example.org!jsmith", Some("jsmith@example.org")),
            ("!jsmith%example.org", Some("jsmith@example.org")),
            ("x!y!z@example.org", Some("y!z@x")),
            ("x!@example.org", Some("@x")),
            ("example.org!@localhost", Some("@example.org")),
            ("jsmith@example.org@localhost", Some("jsmith@example.org")),
            ("jsmith", Some("jsmith")),
            ("!x@example.org", None),
            ("x%@example.org", None),
            ("!@example.org", None),
            ("%@example.org", None),
            ("jsmith%@localhost", None),
            ("!x", None),
        ] {
            assert_eq!(resolve_route(address, here).as_deref(), to, "{address}");
        }
    }

    proptest! {
        #[test]
        fn resolving_ends_and_adds_nothing(address in "[a.@!%]{0,40}|\\PC{0,40}") {
            if let Some(to) = resolve_route(&address, |d| d == "a") {
                prop_assert!(to.len() <= address.len().saturating_add(2));
            }
        }
    }
}
