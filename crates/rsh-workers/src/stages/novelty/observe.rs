//! From a work item to an rsh-novelty [`Observation`].
//!
//! The engine scores the request bytes. The event does not carry them (the credentials stage
//! drops the raw payload of credential events, and request bodies stay in the capture), so
//! the request is rebuilt from what the event keeps:
//!
//! * HTTP: the request head, from method, target as sent, version and the request headers in
//!   their original order and casing (no body);
//! * line protocols: the raw line (or verb and argument), operation `<protocol>.<verb>`;
//! * SSH: the exec command (operation `ssh.exec`);
//! * commands: the command line (operation `shell.command`);
//! * databases and directories: the statement (`db.query`) or filter (`ldap.search`).
//!
//! Other events are not scored. Credentials are represented by the user name only.

use std::net::{IpAddr, Ipv4Addr};

use rsh_attrib::{Attribution, SourceKind};
use rsh_core::{Dataset, Event, Fidelity, ResponseSource, SourceClass as CoreClass};
use rsh_novelty::{Millis, Observation, ObservationContext, RouteMatch, SourceClass};

use super::config::NoveltyConfig;

/// Longest protocol or operation token.
const MAX_TOKEN: usize = 32;
/// Most signature identifiers passed to the engine.
const MAX_SIGNATURES: usize = 32;

fn token(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(MAX_TOKEN)
        .collect::<String>()
        .to_ascii_lowercase()
}

/// A request rebuilt from an event.
pub struct Rebuilt {
    /// Lower-case protocol.
    pub protocol: String,
    /// Protocol operation (non-HTTP).
    pub operation: Option<String>,
    /// The bytes.
    pub raw: Vec<u8>,
    /// Cut at `max_raw_bytes`.
    pub truncated: bool,
}

fn push_capped(out: &mut Vec<u8>, bytes: &[u8], cap: usize, truncated: &mut bool) {
    let room = cap.saturating_sub(out.len());
    if bytes.len() > room {
        *truncated = true;
    }
    out.extend_from_slice(bytes.get(..room.min(bytes.len())).unwrap_or_default());
}

fn http_head(ev: &Event, cap: usize) -> Option<Rebuilt> {
    let req = ev.http.as_ref().and_then(|h| h.request.as_ref());
    let rh = ev.rshoney.http.as_ref();
    let target = rh
        .and_then(|h| h.raw_target.as_deref())
        .or_else(|| ev.url.as_ref().and_then(|u| u.original.as_deref()));
    if ev.dataset() != Dataset::Http && req.is_none() && target.is_none() {
        return None;
    }
    let method = req.and_then(|r| r.method.as_deref()).unwrap_or("GET");
    let version = ev
        .http
        .as_ref()
        .and_then(|h| h.version.as_deref())
        .unwrap_or("1.1");
    let version = version
        .get(..5)
        .filter(|p| p.eq_ignore_ascii_case("http/"))
        .map_or(version, |_| version.get(5..).unwrap_or_default());
    let mut truncated = false;
    let mut raw = Vec::new();
    push_capped(
        &mut raw,
        format!("{method} {} HTTP/{version}\r\n", target.unwrap_or("/")).as_bytes(),
        cap,
        &mut truncated,
    );
    let mut has_ua = false;
    for h in rh
        .and_then(|h| h.request_headers.as_deref())
        .unwrap_or_default()
    {
        let name = h.name.as_deref().unwrap_or("");
        let value = h.value.as_deref().unwrap_or("");
        if name.is_empty() || name.contains(['\r', '\n', ':']) || value.contains(['\r', '\n']) {
            continue;
        }
        has_ua |= name.eq_ignore_ascii_case("user-agent");
        push_capped(
            &mut raw,
            format!("{name}: {value}\r\n").as_bytes(),
            cap,
            &mut truncated,
        );
    }
    if !has_ua
        && let Some(ua) = ev.user_agent.as_ref().and_then(|u| u.original.as_deref())
        && !ua.contains(['\r', '\n'])
    {
        push_capped(
            &mut raw,
            format!("User-Agent: {ua}\r\n").as_bytes(),
            cap,
            &mut truncated,
        );
    }
    push_capped(&mut raw, b"\r\n", cap, &mut truncated);
    Some(Rebuilt {
        protocol: "http".into(),
        operation: None,
        raw,
        truncated,
    })
}

fn text(protocol: String, operation: String, s: &str, cap: usize) -> Rebuilt {
    let mut truncated = false;
    let mut raw = Vec::new();
    push_capped(&mut raw, s.as_bytes(), cap, &mut truncated);
    Rebuilt {
        protocol,
        operation: Some(operation),
        raw,
        truncated,
    }
}

/// The request of an event, if this stage scores its kind.
pub fn rebuild(ev: &Event, cap: usize) -> Option<Rebuilt> {
    if let Some(r) = http_head(ev, cap) {
        return Some(r);
    }
    let r = &ev.rshoney;
    if let Some(l) = &r.line {
        let protocol = l
            .protocol
            .as_deref()
            .map(token)
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| "line".into());
        let verb = l.verb.as_deref().map(token).unwrap_or_default();
        let line = match (l.raw.as_deref(), l.verb.as_deref(), l.argument.as_deref()) {
            (Some(raw), _, _) => raw.to_owned(),
            (None, Some(v), Some(a)) => format!("{v} {a}"),
            (None, Some(v), None) => v.to_owned(),
            _ => return None,
        };
        let op = format!("{protocol}.{verb}");
        return Some(text(protocol, op, &line, cap));
    }
    if let Some(c) = r
        .ssh
        .as_ref()
        .and_then(|s| s.exec.as_ref())
        .and_then(|e| e.command.as_deref())
    {
        return Some(text("ssh".into(), "ssh.exec".into(), c, cap));
    }
    if let Some(c) = ev.process.as_ref().and_then(|p| p.command_line.as_deref()) {
        return Some(text("shell".into(), "shell.command".into(), c, cap));
    }
    if let Some(s) = r.db.as_ref().and_then(|d| d.statement.as_deref()) {
        return Some(text("db".into(), "db.query".into(), s, cap));
    }
    if let Some(f) = r.ldap.as_ref().and_then(|l| l.filter.as_deref()) {
        return Some(text("ldap".into(), "ldap.search".into(), f, cap));
    }
    None
}

/// How the decoy answered, from `rshoney.response`.
pub fn route(ev: &Event) -> RouteMatch {
    let Some(r) = ev.rshoney.response.as_ref() else {
        return RouteMatch::Unknown;
    };
    match (r.source, r.fidelity) {
        // A class rule answered after a miss; the event does not say whether the rule passed
        // the fidelity gate, so it is not taken as validated.
        (Some(ResponseSource::Degraded), _) | (_, Some(Fidelity::Degraded)) => {
            RouteMatch::ClassRule { validated: false }
        }
        // No route of the replica answered: the real software (or a generator) did.
        (
            Some(ResponseSource::Twin | ResponseSource::DressedTwin | ResponseSource::Synthetic),
            _,
        )
        | (_, Some(Fidelity::Synthetic)) => RouteMatch::Miss,
        (Some(ResponseSource::Replica), _) if r.route.is_some() => RouteMatch::Exact,
        _ => RouteMatch::Unknown,
    }
}

fn class(c: Option<CoreClass>) -> SourceClass {
    match c {
        Some(CoreClass::ResearchScanner) => SourceClass::ResearchScanner,
        Some(CoreClass::OwnTooling) => SourceClass::OwnTooling,
        Some(CoreClass::CommodityBot) => SourceClass::CommodityBot,
        Some(CoreClass::ExploitSprayer) => SourceClass::ExploitSprayer,
        Some(CoreClass::HandsOnOperator) => SourceClass::HandsOnOperator,
        Some(CoreClass::Targeted) => SourceClass::Targeted,
        None => SourceClass::Unknown,
    }
}

/// Signatures that matched: every rsh-attrib contribution but tool indicators when the
/// attribute stage ran, else the vulnerabilities the producer attributed.
pub fn signatures(ev: &Event, attribution: Option<&Attribution>) -> Vec<String> {
    let mut out: Vec<String> = match attribution {
        Some(a) => a
            .contributions
            .iter()
            .filter(|c| c.source != SourceKind::ToolLibrary)
            .map(|c| c.label())
            .collect(),
        None => ev
            .rshoney
            .attribution
            .as_ref()
            .and_then(|a| a.vuln.clone())
            .unwrap_or_default()
            .into_iter()
            .map(|v| format!("vuln:{v}"))
            .collect(),
    };
    out.sort();
    out.dedup();
    out.truncate(MAX_SIGNATURES);
    out
}

/// The observation of `ev`, or `None` when this stage does not score its kind.
pub fn observation(
    ev: &Event,
    id: &str,
    at: Millis,
    attribution: Option<&Attribution>,
    cfg: &NoveltyConfig,
) -> Option<(Observation, bool)> {
    let req = rebuild(ev, cfg.max_raw_bytes)?;
    let decoy = ev.rshoney.decoy.as_ref();
    let (product, version) = match decoy.and_then(|d| d.profile.as_deref()) {
        Some(p) => match p.split_once('@') {
            Some((n, v)) => (n.to_owned(), Some(v.to_owned())),
            None => (p.to_owned(), None),
        },
        None => (String::new(), None),
    };
    let traits = cfg.profiles.get(&product).copied().unwrap_or_default();
    let source: IpAddr = ev
        .source
        .as_ref()
        .and_then(|s| s.ip)
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let ctx = ObservationContext {
        decoy: decoy.and_then(|d| d.id.clone()).unwrap_or_default(),
        product,
        version,
        pre_auth: traits.pre_auth,
        edge_device: traits.edge_device,
        route: route(ev),
        signatures: signatures(ev, attribution),
        source,
        source_class: class(
            ev.rshoney
                .attribution
                .as_ref()
                .and_then(|a| a.source_class.flatten()),
        ),
        session: ev
            .rshoney
            .session
            .as_ref()
            .and_then(|s| s.id.clone())
            .unwrap_or_default(),
        operation: req.operation.clone(),
        credential_user: ev.user.as_ref().and_then(|u| u.name.clone()),
    };
    let truncated = req.truncated;
    Some((
        Observation::new(id, at, req.protocol, req.raw, ctx),
        truncated,
    ))
}
