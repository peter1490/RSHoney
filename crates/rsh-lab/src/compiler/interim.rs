//! `100 Continue` per route, for a reference that does not send it to every request that asks.
//!
//! The engine has one policy for `Expect: 100-continue`. A server that sends the interim
//! response only where it goes on to serve something (nginx: before a file, not before a 404 or
//! a 405) cannot be described by it; each route then says for itself what precedes its answers
//! (`interim/*.yaml`, `before: body`).

use std::collections::BTreeSet;

use rsh_profile::spec::{
    BytesMatchSpec, ConditionSpec, HeaderCondSpec, InterimPhaseSpec, InterimSpec, LineEndingSpec,
    OccurrenceSpec,
};
use rsh_profile::{ByteLit, TemplateSource};

use crate::compiler::plan::{self, ProbeIr};
use crate::compiler::policy::body_with_head;

fn lit(bytes: &[u8]) -> ByteLit {
    ByteLit(bytes.to_vec())
}

/// The status line of an interim response that is nothing but its status line.
fn status_line(message: &[u8]) -> Option<String> {
    let line = message.strip_suffix(b"\r\n\r\n")?;
    if line.iter().any(|b| matches!(b, b'\r' | b'\n' | b'$')) {
        return None;
    }
    String::from_utf8(line.to_vec()).ok()
}

/// Whether body bytes of request `k` came with its head in the exemplar run.
fn came_with_head(p: &ProbeIr<'_>, k: usize) -> bool {
    let e = p.exchanges.first().and_then(|ex| ex.get(k));
    p.runs
        .first()
        .zip(e)
        .is_some_and(|(r, e)| body_with_head(r, e) > 0)
}

/// Whether the reference sent an interim response to any request whose body had already
/// begun to arrive. When it never did, such a request without one says nothing about its
/// route: `connection_policy.continue_when_body_arrived` leaves it out.
fn continues_a_body_that_came(probes: &[ProbeIr<'_>]) -> bool {
    probes.iter().any(|p| {
        p.interim
            .iter()
            .enumerate()
            .any(|(k, m)| !m.is_empty() && came_with_head(p, k))
    })
}

/// What precedes the answers of route `id`, whose members are `(probe, exchange)` pairs.
/// `Ok(None)`: nothing. An error says why one route cannot describe its members.
pub(crate) fn route_interim(
    id: &str,
    members: &[(usize, usize)],
    probes: &[ProbeIr<'_>],
) -> Result<Option<InterimSpec>, String> {
    let mut got: Option<&[Vec<u8>]> = None;
    let mut without = false;
    let mut versions = BTreeSet::new();
    let never_with_body = !continues_a_body_that_came(probes);
    for &(pi, k) in members {
        let Some(p) = probes.get(pi) else {
            continue;
        };
        let Some(e) = p.exchanges.first().and_then(|ex| ex.get(k)) else {
            continue;
        };
        if k >= p.reachable
            || !plan::expects_continue(&e.view)
            // Answered on its head: there is no body to ask for.
            || p.early.get(k).copied().flatten().is_some()
        {
            continue;
        }
        let messages = p.interim.get(k).map_or(&[][..], Vec::as_slice);
        if messages.is_empty() {
            without |= !(never_with_body && came_with_head(p, k));
            continue;
        }
        if got.is_some_and(|g| g != messages) {
            return Err("its requests received different interim responses".into());
        }
        got = Some(messages);
        versions.insert(e.view.version.to_vec());
    }
    let Some(messages) = got else {
        return Ok(None);
    };
    if without {
        return Err(
            "some of its requests with Expect: 100-continue received an interim response and \
             others none"
                .into(),
        );
    }
    let [message] = messages else {
        return Err("more than one interim response before an answer".into());
    };
    let Some(status) = status_line(message) else {
        return Err("an interim response with header lines has no compiled form".into());
    };
    let expect = ConditionSpec::Header(HeaderCondSpec {
        name: lit(b"expect"),
        name_case_sensitive: false,
        present: None,
        value: Some(BytesMatchSpec {
            normalise: Vec::new(),
            case_insensitive: true,
            equals: Some(lit(b"100-continue")),
            one_of: None,
            prefix: None,
            suffix: None,
            contains: None,
            regex: None,
            length: None,
        }),
        occurrence: OccurrenceSpec::default(),
        count: None,
    });
    let version = ConditionSpec::Version(BytesMatchSpec {
        normalise: Vec::new(),
        case_insensitive: false,
        equals: None,
        one_of: Some(versions.iter().map(|v| lit(v)).collect()),
        prefix: None,
        suffix: None,
        contains: None,
        regex: None,
        length: None,
    });
    Ok(Some(InterimSpec {
        route: id.to_owned(),
        when: Some(ConditionSpec::All(vec![expect, version])),
        before: InterimPhaseSpec::Body,
        status: TemplateSource::Text(status),
        headers: Vec::new(),
        line_ending: LineEndingSpec::Crlf,
        latency: None,
    }))
}
