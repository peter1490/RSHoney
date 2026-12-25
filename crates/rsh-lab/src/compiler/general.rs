//! Generalisation (docs/03 §4.4): class rules for `class:` families and parametric routes for
//! probes that differ in one path segment. A proposal is accepted only if, compiled from a
//! training subset, it predicts the held-out members through the real runtime (differ passes)
//! and reproduces every member. Rejected proposals keep the exact routes and are reported with
//! a counter-example.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use rsh_base::{ConnInfo, Env, TlsSummary, Transport};
use rsh_profile::spec::{
    BeforeBodySpec, BytesMatchSpec, ClassMatchSpec, ConditionSpec, MatchSpec, ParametricMatchSpec,
    RouteSpec,
};
use rsh_profile::{
    ByteLit, FormSpec, HttpRequestView, PlannedHeader, PlannedMessage, RequestContext,
};
use serde::{Deserialize, Serialize};

use crate::compiler::emit::{Emitted, FieldExpr, emit};
use crate::compiler::forms;
use crate::compiler::generate::split_target;
use crate::compiler::interim;
use crate::compiler::ir::{MsgIr, PartIr};
use crate::compiler::plan::{Cand, KeyPlan, ProbeIr};
use crate::compiler::predict::Layout;
use crate::compiler::surface;
use crate::compiler::{
    Assembly, CompileError, CompilerConfig, RouteMembers, Source, first_difference, ident,
    replay_all,
};
use crate::util::{escape_bytes, sha256_hex};

/// Outcome of one proposal.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProposalReport {
    /// `class` or `parametric`.
    pub kind: String,
    pub family: String,
    pub route: String,
    pub members: Vec<String>,
    pub trained: Vec<String>,
    pub held_out: Vec<String>,
    pub accepted: bool,
    /// Why: the validation that passed, or the counter-example.
    pub reason: String,
    /// Accepted class rule: probes outside the family (keyed exactly, so answered by their own
    /// route) that the rule would answer if they were unseen, and that the reference answers
    /// differently. The rule mispredicts requests of their shape; they are listed so the
    /// report says where the rule stops being evidence.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exceptions: Vec<String>,
    /// Exceptions excluded from the rule: each a request shape (a path condition) that holds
    /// for the exceptions it covers and for no request the rule answers in its own form. The
    /// rule's `when` refuses that shape, so an unseen request shaped like an exception is not
    /// answered by the rule.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclusions: Vec<Exclusion>,
    /// Candidate whose exemplar the route was emitted from, and the emission.
    #[serde(skip)]
    pub exemplar_cand: Option<usize>,
    #[serde(skip)]
    pub emitted: Option<Emitted>,
    /// Generalised form of the accepted response (YAML signature).
    #[serde(skip)]
    pub form: Option<String>,
}

/// A request shape excluded from a class rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exclusion {
    /// The excluded shape, as the condition the rule negates (`path contains "%2"`, `path one
    /// of […]`).
    pub condition: String,
    /// Exceptions of the rule the shape covers.
    pub covers: Vec<String>,
}

struct Member {
    pi: usize,
    ci: usize,
    label: String,
    /// Response in generalised form (YAML signature) and its emission.
    form: Result<(String, Emitted), String>,
}

/// Widens reflections of the request path into `${req.path}` (or `${param.<name>}` for a
/// parametric proposal): fields reflecting a path parameter together with the adjacent literal
/// path bytes, and literal copies of the whole path (at least 4 bytes long).
fn widen(
    msg: &MsgIr,
    rx: &[u8],
    exprs: &HashMap<String, FieldExpr>,
    path: &[u8],
    segment: Option<(&[u8], &str)>,
) -> (MsgIr, HashMap<String, FieldExpr>) {
    let mut exprs = exprs.clone();
    let mut n = 0usize;
    let mut fix = |parts: &[PartIr], exprs: &mut HashMap<String, FieldExpr>| -> Vec<PartIr> {
        let mut out: Vec<PartIr> = Vec::new();
        for p in parts {
            if let Some(id) = &p.field {
                let e = exprs
                    .get(id)
                    .and_then(|f| f.expr.clone())
                    .unwrap_or_default();
                if e.starts_with("param.") && !e.contains('|') {
                    let v = rx.get(p.range.clone()).unwrap_or(&[]);
                    if let Some(at) = crate::util::find(path, v) {
                        let a = &path[..at];
                        let b = &path[at + v.len()..];
                        let before = p
                            .range
                            .start
                            .checked_sub(a.len())
                            .and_then(|s| rx.get(s..p.range.start));
                        let after = rx.get(p.range.end..p.range.end + b.len());
                        if before == Some(a) && after == Some(b) {
                            // Cut the adjacent literal bytes out of the neighbours.
                            let start = p.range.start - a.len();
                            let end = p.range.end + b.len();
                            if let Some(last) = out.last_mut()
                                && last.field.is_none()
                                && last.range.end == p.range.start
                                && last.range.start <= start
                            {
                                last.range.end = start;
                                if last.range.is_empty() {
                                    out.pop();
                                }
                            }
                            let new_id = format!("{id}~path");
                            exprs.insert(
                                new_id.clone(),
                                FieldExpr {
                                    expr: Some("req.path".into()),
                                    class: "reflects req.path (generalised)".into(),
                                },
                            );
                            out.push(PartIr {
                                range: start..end,
                                field: Some(new_id),
                            });
                            continue;
                        }
                    }
                }
                out.push(p.clone());
                continue;
            }
            // Literal: skip bytes already absorbed by a widened field.
            let mut r = p.range.clone();
            if let Some(last) = out.last()
                && last.range.end > r.start
            {
                r.start = last.range.end.min(r.end);
            }
            if r.is_empty() {
                continue;
            }
            // Literal copies of the path (or of the parameter segment).
            let lit = rx.get(r.clone()).unwrap_or(&[]);
            let (needle, expr): (&[u8], String) = match segment {
                Some((seg, name)) if crate::util::find(lit, path).is_none() => {
                    (seg, format!("param.{name}"))
                }
                _ => (path, "req.path".to_owned()),
            };
            if needle.len() < 4 {
                out.push(PartIr {
                    range: r,
                    field: None,
                });
                continue;
            }
            let mut pos = r.start;
            for hit in crate::util::find_all(lit, needle) {
                let abs = r.start + hit;
                if abs < pos {
                    continue;
                }
                if abs > pos {
                    out.push(PartIr {
                        range: pos..abs,
                        field: None,
                    });
                }
                n += 1;
                let id = format!("~lit{n}");
                exprs.insert(
                    id.clone(),
                    FieldExpr {
                        expr: Some(expr.clone()),
                        class: format!("reflects {expr} (generalised)"),
                    },
                );
                out.push(PartIr {
                    range: abs..abs + needle.len(),
                    field: Some(id),
                });
                pos = abs + needle.len();
            }
            if pos < r.end {
                out.push(PartIr {
                    range: pos..r.end,
                    field: None,
                });
            }
        }
        out
    };
    let mut m = msg.clone();
    if let Some(s) = &mut m.status {
        s.parts = fix(&s.parts, &mut exprs);
    }
    for h in &mut m.headers {
        h.parts = fix(&h.parts, &mut exprs);
    }
    m.body = fix(&m.body, &mut exprs);
    (m, exprs)
}

fn form_of(
    p: &ProbeIr<'_>,
    c: &Cand,
    inline_max: usize,
    segment: Option<(&[u8], &str)>,
) -> Result<(String, Emitted), String> {
    let r0 = p.runs.first().ok_or("no run")?;
    let msg = c
        .message
        .as_ref()
        .or_else(|| p.msgs.get(c.exchange))
        .ok_or("silent response")?;
    let e0 = p
        .exchanges
        .first()
        .and_then(|e| e.get(c.exchange))
        .ok_or("no request")?;
    let (path, _) = split_target(&e0.view.target);
    let (m, exprs) = widen(msg, &r0.rx, &c.exprs, path, segment);
    let fate = p.fates.get(c.exchange).cloned().unwrap_or_default();
    let em = emit(Some(&m), &r0.rx, &exprs, inline_max, fate)?;
    let sig = format!(
        "{}\n{}",
        rsh_profile::spec::to_yaml(&em.response).unwrap_or_default(),
        rsh_profile::spec::to_yaml(&c.vars).unwrap_or_default()
    );
    Ok((sig, em))
}

/// First differing line of two generalised forms.
fn form_difference(a: &Member, b: &Member) -> String {
    match (&a.form, &b.form) {
        (Ok((x, _)), Ok((y, _))) => x
            .lines()
            .zip(y.lines())
            .find(|(p, q)| p != q)
            .map(|(p, q)| {
                format!(
                    "; generalised forms differ: {:?} vs {:?}",
                    q.trim(),
                    p.trim()
                )
            })
            .unwrap_or_default(),
        _ => String::new(),
    }
}

/// First differing byte of two members' exemplar responses, and of their generalised forms.
fn counter_example(probes: &[ProbeIr<'_>], cands: &[Cand], a: &Member, b: &Member) -> String {
    let bytes = |m: &Member| -> Vec<u8> {
        let c = &cands[m.ci];
        let p = &probes[m.pi];
        match (p.runs.first(), p.msgs.get(c.exchange)) {
            (Some(r), Some(msg)) => r.rx.get(msg.range.clone()).unwrap_or(&[]).to_vec(),
            _ => Vec::new(),
        }
    };
    let (x, y) = (bytes(a), bytes(b));
    let at = x
        .iter()
        .zip(&y)
        .position(|(p, q)| p != q)
        .unwrap_or(x.len().min(y.len()));
    format!(
        "{} answers differently from {}: first differing byte {at}: {:?} vs {:?}{}",
        b.label,
        a.label,
        escape_bytes(y.get(at..).unwrap_or(&[]), 40),
        escape_bytes(x.get(at..).unwrap_or(&[]), 40),
        form_difference(a, b)
    )
}

/// Deterministic split: members ordered by the hash of their label; the last `h` are held out.
fn split(members: &[usize], labels: &[String], holdout: f64) -> (Vec<usize>, Vec<usize>) {
    let mut order: Vec<usize> = members.to_vec();
    order.sort_by_key(|&i| sha256_hex(labels.get(i).map_or(b"".as_slice(), |l| l.as_bytes())));
    let n = order.len();
    let h = ((n as f64 * holdout).round() as usize).clamp(1, n.saturating_sub(1));
    let held = order.split_off(n - h);
    (order, held)
}

/// What a rule requires, the surface apart, and the surface it is held to.
fn claims(rule: &RouteSpec) -> (Vec<&ConditionSpec>, Option<bool>) {
    let all: Vec<&ConditionSpec> = match &rule.when {
        Some(ConditionSpec::All(all)) => all.iter().collect(),
        other => other.iter().collect(),
    };
    let surface = all.iter().find_map(|c| match c {
        ConditionSpec::Tls(tls) => Some(*tls),
        _ => None,
    });
    let rest = all.into_iter();
    (
        rest.filter(|c| !matches!(c, ConditionSpec::Tls(_)))
            .collect(),
        surface,
    )
}

/// The surface every one of these probes was asked on, when it is one.
fn surface_of(mut pis: impl Iterator<Item = usize>, probes: &[ProbeIr<'_>]) -> Option<bool> {
    let tls = |pi: usize| {
        let run = probes.get(pi)?.runs.first()?;
        Some(!run.run.tls.is_empty())
    };
    let first = tls(pis.next()?)?;
    pis.all(|pi| tls(pi) == Some(first)).then_some(first)
}

/// Whether two class rules claim the same requests and answer them differently.
fn contradicts(a: &RouteSpec, b: &RouteSpec) -> bool {
    let (wa, sa) = claims(a);
    let (wb, sb) = claims(b);
    matches!(a.matcher, MatchSpec::Class(_))
        && matches!(b.matcher, MatchSpec::Class(_))
        && wa == wb
        && sa.zip(sb).is_none_or(|(a, b)| a == b)
        && (a.forms.is_empty() || b.forms.is_empty() || a.forms.iter().any(|f| b.forms.contains(f)))
        && a.response != b.response
}

#[allow(clippy::too_many_arguments)]
async fn try_family(
    kind: &str,
    family: &str,
    members: Vec<Member>,
    make_route: &dyn Fn(&Emitted, &Cand) -> RouteSpec,
    asm: &mut Assembly,
    route_members: &mut Vec<RouteMembers>,
    probes: &[ProbeIr<'_>],
    cands: &[Cand],
    sources: &[Source],
    layouts: &[Layout],
    persona: &serde_json::Value,
    cfg: &CompilerConfig,
    regress: &[usize],
    env: Arc<dyn Env>,
) -> Result<ProposalReport, CompileError> {
    let labels: Vec<String> = members.iter().map(|m| m.label.clone()).collect();
    let idx: Vec<usize> = (0..members.len()).collect();
    let (train, held) = split(&idx, &labels, cfg.generalise.holdout);
    let mut report = ProposalReport {
        kind: kind.into(),
        family: family.into(),
        route: String::new(),
        members: labels.clone(),
        trained: train.iter().map(|&i| labels[i].clone()).collect(),
        held_out: held.iter().map(|&i| labels[i].clone()).collect(),
        accepted: false,
        reason: String::new(),
        exceptions: Vec::new(),
        exclusions: Vec::new(),
        exemplar_cand: None,
        emitted: None,
        form: None,
    };
    // (a) The training members agree on one generalised response.
    let Some(&t0) = train.first() else {
        report.reason = "no training member".into();
        return Ok(report);
    };
    let first = &members[t0];
    // Members answered on the head and members answered after the body are not one class.
    if let Some(m) = members
        .iter()
        .find(|m| cands[m.ci].before_body != cands[first.ci].before_body)
    {
        report.reason = format!(
            "{} and {} differ in when they are answered (before or after the body)",
            first.label, m.label
        );
        return Ok(report);
    }
    let (sig0, em0) = match &first.form {
        Ok(f) => f.clone(),
        Err(e) => {
            report.reason = format!("{}: {e}", first.label);
            return Ok(report);
        }
    };
    for &i in train.iter().skip(1) {
        match &members[i].form {
            Ok((s, _)) if *s == sig0 => {}
            Ok(_) => {
                report.reason = counter_example(probes, cands, first, &members[i]);
                return Ok(report);
            }
            Err(e) => {
                report.reason = format!("{}: {e}", members[i].label);
                return Ok(report);
            }
        }
    }
    let mut route = make_route(&em0, &cands[first.ci]);
    let trained: Vec<(usize, usize)> = train
        .iter()
        .map(|&i| (members[i].pi, cands[members[i].ci].exchange))
        .collect();
    route.forms = forms::forms_of(&trained, probes, &cfg.forms);
    report.route = route.id.clone();
    // Rules that claim the same requests and answer them differently are told apart by the
    // surface, when one family was asked in clear only and the other over TLS only.
    let ours = surface_of(members.iter().map(|m| m.pi), probes);
    let mut apart: Vec<(String, bool)> = Vec::new();
    for other in asm.routes.iter().filter(|r| contradicts(r, &route)) {
        let theirs = route_members
            .iter()
            .find(|m| m.0 == other.id)
            .and_then(|m| surface_of(m.1.iter().map(|x| x.0), probes));
        match ours.zip(theirs) {
            Some((ours, theirs)) if ours != theirs => apart.push((other.id.clone(), theirs)),
            _ => {
                report.reason = format!(
                    "{} has the same conditions and answers differently: the request features \
                     do not tell the two families apart",
                    other.id
                );
                return Ok(report);
            }
        }
    }
    if let Some(ours) = ours.filter(|_| !apart.is_empty()) {
        surface::require(&mut route, ConditionSpec::Tls(ours));
    }
    let route_interim = if asm.per_route_interim {
        match interim::route_interim(&route.id, &trained, probes) {
            Ok(i) => i,
            Err(why) => {
                report.reason = why;
                return Ok(report);
            }
        }
    } else {
        None
    };
    // Trial bundle: family routes out, the proposal in.
    let fam: HashSet<(usize, usize)> = members
        .iter()
        .map(|m| (m.pi, cands[m.ci].exchange))
        .collect();
    let mut trial = asm.clone();
    if let Some(i) = route_interim {
        trial.interim.insert(route.id.clone(), i);
    }
    let mut trial_members = route_members.clone();
    let mut removed: Vec<String> = Vec::new();
    trial_members.retain(|(rid, ms, _)| {
        let all_in = ms.iter().all(|m| fam.contains(m));
        if all_in {
            removed.push(rid.clone());
        }
        !all_in
    });
    trial.routes.retain(|r| !removed.contains(&r.id));
    for (id, theirs) in &apart {
        for other in trial.routes.iter_mut().filter(|r| &r.id == id) {
            surface::require(other, ConditionSpec::Tls(*theirs));
        }
    }
    for b in &em0.blobs {
        trial.blobs.insert(b.sha256.clone(), b.bytes.clone());
    }
    // The proposal's latency: the pooled distribution of its members.
    if let Some(class) = &route.latency {
        let pooled: Vec<u64> = members
            .iter()
            .flat_map(|m| crate::compiler::probe_samples(&probes[m.pi]))
            .collect();
        if let Some(d) = crate::compiler::distribution(pooled) {
            trial.profile.latency.classes.insert(class.clone(), d);
        }
    }
    // Precedence: a class rule goes before every class rule with fewer conditions (the runtime
    // answers with the first validated class rule whose conditions hold).
    let at = trial
        .routes
        .iter()
        .position(|r| {
            matches!(r.matcher, MatchSpec::Class(_)) && specificity(r) < specificity(&route)
        })
        .unwrap_or(trial.routes.len());
    trial.routes.insert(at, route.clone());
    trial_members.push((
        route.id.clone(),
        fam.iter().copied().collect(),
        kind.to_owned(),
    ));
    // (b) Hold-out: predict the held-out members through the runtime, and still predict the
    // held-out members of every proposal accepted before (a new rule must not take them).
    let sel = |pis: &[usize]| -> Vec<HashSet<String>> {
        let mut v = vec![HashSet::new(); sources.len()];
        for &pi in pis {
            let p = &probes[pi];
            if let Some(s) = v.get_mut(p.src) {
                s.insert(p.model.probe.clone());
            }
        }
        v
    };
    let of = |ids: &[usize]| -> Vec<usize> { ids.iter().map(|&i| members[i].pi).collect() };
    for (stage, pis) in [
        ("held-out", of(&held)),
        ("member", of(&idx)),
        ("earlier held-out", regress.to_vec()),
    ] {
        if pis.is_empty() {
            continue;
        }
        let probes_sel = sel(&pis);
        let diffs = match replay_all(
            &trial,
            persona,
            sources,
            layouts,
            Some(&probes_sel),
            env.clone(),
        )
        .await
        {
            Ok(d) => d,
            Err(e) => {
                report.reason = format!("trial bundle refused: {e}");
                return Ok(report);
            }
        };
        if let Some((si, p)) = diffs
            .iter()
            .enumerate()
            .flat_map(|(si, d)| d.probes.iter().map(move |p| (si, p)))
            .find(|(_, p)| !p.passed)
        {
            report.reason = format!(
                "{stage} {}/{} is not predicted: {}",
                sources[si].analysis.corpus.set,
                p.probe,
                first_difference(p)
            );
            return Ok(report);
        }
    }
    // (c) Its redirects, followed, leave it, and it claims no directory nobody captured.
    let rt = match trial
        .bundle()
        .and_then(|(b, _)| crate::compiler::lab_runtime(Arc::new(b), persona.clone(), env))
    {
        Ok(rt) => rt,
        Err(e) => {
            report.reason = format!("trial bundle refused: {e}");
            return Ok(report);
        }
    };
    if let Some(why) = redirect_fault(&rt, &route, &members, probes).await {
        report.reason = why;
        return Ok(report);
    }
    report.accepted = true;
    report.reason = format!(
        "trained on {} member(s); {} held-out member(s) predicted through the runtime and every member reproduced (differ passed)",
        train.len(),
        held.len()
    );
    report.exemplar_cand = Some(first.ci);
    report.emitted = Some(em0);
    report.form = Some(sig0);
    *asm = trial;
    *route_members = trial_members;
    Ok(report)
}

/// Most redirects followed when looking for a loop.
const MAX_REDIRECT_HOPS: usize = 8;
/// A path segment no capture asks for: what a rule answers to it, it answers to any such path.
const UNCAPTURED: &str = "rsh-lab-uncaptured";

/// Whether the rule is held to paths it was captured with.
fn path_pinned(rule: &RouteSpec) -> bool {
    matches!(&rule.when, Some(ConditionSpec::All(all))
        if all.iter().any(|c| matches!(c, ConditionSpec::Path(m) if m.equals.is_some())))
}

/// Scheme and authority of an absolute URL, and what follows them.
fn split_url(url: &[u8]) -> Option<(bool, &[u8], &[u8])> {
    let (tls, rest) = match url.strip_prefix(b"https://") {
        Some(rest) => (true, rest),
        None => (false, url.strip_prefix(b"http://")?),
    };
    let end = rest
        .iter()
        .position(|&b| b == b'/' || b == b'?')
        .unwrap_or(rest.len());
    let (authority, after) = rest.split_at_checked(end)?;
    Some((tls, authority, after))
}

/// Path of a request target or of a `Location`: no scheme, authority or query.
fn path_of(target: &[u8]) -> &[u8] {
    split_target(split_url(target).map_or(target, |u| u.2)).0
}

/// The request a client makes after being redirected from `from` to `location`.
fn followed(
    from: &HttpRequestView,
    tls: Option<&TlsSummary>,
    status: u16,
    location: &[u8],
) -> (HttpRequestView, Option<TlsSummary>) {
    let mut next = from.clone();
    let mut over = tls.cloned();
    if let Some((https, authority, after)) = split_url(location) {
        over = https.then(|| over.unwrap_or_default());
        for (name, value) in &mut next.headers {
            if name.eq_ignore_ascii_case(b"host") {
                *value = authority.to_vec().into();
            }
        }
        next.target = if after.starts_with(b"/") {
            after.to_vec().into()
        } else {
            [b"/", after].concat().into()
        };
    } else if location.starts_with(b"/") {
        next.target = location.to_vec().into();
    } else {
        // Relative to the directory of the request's path.
        let path = path_of(&from.target);
        let dir = path.iter().rposition(|&b| b == b'/').map_or(0, |i| i + 1);
        next.target = [path.get(..dir).unwrap_or(b"/"), location].concat().into();
    }
    // Clients turn a redirected POST into a GET, except for 307 and 308.
    if matches!(status, 301..=303) && next.method.eq_ignore_ascii_case(b"POST") {
        next.method = b"GET".to_vec().into();
        next.body = Vec::new().into();
        next.body_length = 0;
        next.headers.retain(|(n, _)| {
            !n.eq_ignore_ascii_case(b"content-length") && !n.eq_ignore_ascii_case(b"content-type")
        });
    }
    (next, over)
}

/// The value of a `Location` header line, however the line is written.
fn location_of(header: &PlannedHeader) -> Option<&[u8]> {
    let (name, value) = match header {
        PlannedHeader::Pair { name, value, .. } => (&name[..], &value[..]),
        PlannedHeader::Raw(line) => {
            let colon = line.iter().position(|&b| b == b':')?;
            (line.get(..colon)?, line.get(colon + 1..)?)
        }
    };
    name.eq_ignore_ascii_case(b"location")
        .then(|| value.trim_ascii())
}

/// The route that answers `view`, and the status and `Location` of a redirect.
async fn redirect_of(
    rt: &rsh_profile::Runtime,
    view: &HttpRequestView,
    tls: Option<&TlsSummary>,
) -> Option<(String, Option<(u16, Vec<u8>)>)> {
    let conn = ConnInfo {
        peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 40_000),
        local: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 80),
        transport: Transport::Tcp,
        decoy_id: "rsh-lab-redirects".into(),
        session_id: "redirects".into(),
        tls: tls.cloned(),
    };
    let outcome = rt
        .respond(
            view,
            &RequestContext {
                conn: &conn,
                actor: None,
            },
        )
        .await;
    let plan = outcome.plan()?;
    let redirect = match &plan.message {
        Some(PlannedMessage::Http(m)) => {
            m.status_code
                .filter(|c| (300..400).contains(c))
                .and_then(|code| {
                    m.headers
                        .iter()
                        .find_map(location_of)
                        .map(|v| (code, v.to_vec()))
                })
        }
        _ => None,
    };
    Some((plan.annotations.route_id.clone(), redirect))
}

/// Why the redirects of a generalised rule are not safe to serve, if they are not.
///
/// The rule is asked for its members' requests and for the same requests on paths nobody
/// captured. A redirect to the request's own path plus `/` says the path is a directory: a rule
/// that is not held to its captured paths cannot say so. A redirect that, followed, comes back
/// to the rule may never end.
async fn redirect_fault(
    rt: &rsh_profile::Runtime,
    rule: &RouteSpec,
    members: &[Member],
    probes: &[ProbeIr<'_>],
) -> Option<String> {
    for member in members {
        let Some(p) = probes.get(member.pi) else {
            continue;
        };
        let Some(view) = p.exchanges.first().and_then(|e| e.first()).map(|e| &e.view) else {
            continue;
        };
        let tls = p
            .runs
            .first()
            .and_then(|r| crate::compiler::plan::tls_of(&r.run));
        let (path, query) = split_target(&view.target);
        let base = path.strip_suffix(b"/").unwrap_or(path);
        let unknown: Vec<Vec<u8>> = match &rule.matcher {
            MatchSpec::Parametric(m) => vec![m.path.replace("{p}", UNCAPTURED).into_bytes()],
            _ => vec![
                [base, b"/", UNCAPTURED.as_bytes()].concat(),
                [b"/", UNCAPTURED.as_bytes()].concat(),
            ],
        };
        let mut asked = vec![view.clone()];
        for mut target in unknown {
            if let Some(q) = query {
                target.push(b'?');
                target.extend_from_slice(q);
            }
            let mut other = view.clone();
            other.target = target.into();
            asked.push(other);
        }
        for start in asked {
            let mut next = (start.clone(), tls.clone());
            let mut answered = false;
            for hop in 0..MAX_REDIRECT_HOPS {
                let Some((route, redirect)) = redirect_of(rt, &next.0, next.1.as_ref()).await
                else {
                    break;
                };
                let own = route == rule.id;
                let shown = escape_bytes(path_of(&next.0.target), 60);
                if own && answered {
                    return Some(format!(
                        "{}: its redirect, followed, is answered by the same rule again (at \
                         {shown})",
                        member.label
                    ));
                }
                answered |= own;
                let Some((status, location)) = redirect else {
                    break;
                };
                if hop == 0 && own && !path_pinned(rule) {
                    let directory = [path_of(&next.0.target), b"/"].concat();
                    if path_of(&location) == directory {
                        return Some(format!(
                            "{}: it redirects {shown} to the same path plus '/', which says the \
                             path is a directory; only a rule held to captured directories may",
                            member.label
                        ));
                    }
                }
                next = followed(&next.0, next.1.as_ref(), status, &location);
            }
        }
    }
    None
}

/// Fills `exceptions` of the accepted class rules: probes outside every accepted family, keyed
/// exactly (they keep their own route), that the generalised routes alone (parametric routes,
/// then class rules in their precedence order, through the real runtime) would answer with a
/// class rule, in a generalised form other than the rule's.
#[allow(clippy::too_many_arguments)]
async fn class_exceptions(
    asm: &mut Assembly,
    route_members: &[RouteMembers],
    probes: &[ProbeIr<'_>],
    cands: &[Cand],
    single: &[(usize, usize)],
    taken: &HashSet<usize>,
    persona: &serde_json::Value,
    inline: usize,
    out: &mut [ProposalReport],
    env: Arc<dyn Env>,
) -> Result<(), CompileError> {
    if !out.iter().any(|r| r.accepted && r.kind == "class") {
        return Ok(());
    }
    // Per accepted class rule (index in `out`): exceptions and agreeing probes (answered by
    // the rule in its own form), as probe indices.
    let mut excepted: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    let mut agreeing: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    {
        let rt = generalised_runtime(asm, persona, env.clone())?;
        for &(pi, ci) in single {
            if taken.contains(&pi) || !matches!(cands[ci].key, KeyPlan::Exact { .. }) {
                continue;
            }
            let Some(route_id) = answering_route(&rt, &probes[pi]).await else {
                continue;
            };
            let Some(ri) = out
                .iter()
                .position(|r| r.accepted && r.kind == "class" && r.route == route_id)
            else {
                continue;
            };
            let same = match (
                &out[ri].form,
                form_of(&probes[pi], &cands[ci], inline, None),
            ) {
                (Some(f), Ok((g, _))) => *f == g,
                _ => false,
            };
            if same {
                agreeing.entry(ri).or_default().push(pi);
            } else if out[ri].exceptions.len() < MAX_EXCEPTIONS {
                out[ri].exceptions.push(probes[pi].member(0));
                excepted.entry(ri).or_default().push(pi);
            }
        }
    }
    // Exclude the exceptions' shapes from their rule.
    let path_of = |pi: usize| -> Option<Vec<u8>> {
        probes[pi]
            .exchanges
            .first()
            .and_then(|e| e.first())
            .map(|e| split_target(&e.view.target).0.to_vec())
    };
    let mut changed: Vec<(usize, Vec<ConditionSpec>, Vec<Exclusion>)> = Vec::new();
    for (&ri, exc) in &excepted {
        let route_id = out[ri].route.clone();
        let mut keep: Vec<usize> = agreeing.get(&ri).cloned().unwrap_or_default();
        if let Some((_, ms, _)) = route_members.iter().find(|(id, _, _)| *id == route_id) {
            keep.extend(ms.iter().map(|(pi, _)| *pi));
        }
        let keep_paths: Vec<Vec<u8>> = keep.iter().filter_map(|&pi| path_of(pi)).collect();
        let exc_paths: Vec<(String, Vec<u8>)> = exc
            .iter()
            .filter_map(|&pi| path_of(pi).map(|p| (probes[pi].member(0), p)))
            .collect();
        // A rule is excluded from the shapes of its exceptions only when the exceptions are the
        // minority: when most requests the rule covers are answered otherwise (existing
        // resources answered by their exact routes), the rule's answer is the product's
        // answer to unseen requests, and excluding the exceptions' shapes would take it from
        // unseen requests that share a byte sequence with them.
        if exc_paths.len() >= keep_paths.len() {
            continue;
        }
        let shapes = exclusion_shapes(&exc_paths, &keep_paths);
        if shapes.is_empty() {
            continue;
        }
        let (conds, excl): (Vec<ConditionSpec>, Vec<Exclusion>) = shapes.into_iter().unzip();
        changed.push((ri, conds, excl));
    }
    if changed.is_empty() {
        return Ok(());
    }
    let mut trial = asm.clone();
    for (ri, conds, _) in &changed {
        if let Some(r) = trial.routes.iter_mut().find(|r| r.id == out[*ri].route) {
            let mut all = match r.when.take() {
                Some(ConditionSpec::All(v)) => v,
                Some(c) => vec![c],
                None => Vec::new(),
            };
            all.extend(
                conds
                    .iter()
                    .cloned()
                    .map(|c| ConditionSpec::Not(Box::new(c))),
            );
            r.when = Some(ConditionSpec::All(all));
        }
    }
    // Verify through the runtime: every covered exception is no longer answered by its rule,
    // every member and agreeing probe still is. A rule whose check fails keeps no exclusion.
    let rt = generalised_runtime(&trial, persona, env)?;
    let mut refused: HashSet<usize> = HashSet::new();
    for (ri, _, _) in &changed {
        let route_id = &out[*ri].route;
        let mut keep: Vec<usize> = agreeing.get(ri).cloned().unwrap_or_default();
        if let Some((_, ms, _)) = route_members.iter().find(|(id, _, _)| id == route_id) {
            keep.extend(ms.iter().map(|(pi, _)| *pi));
        }
        for pi in keep {
            if answering_route(&rt, &probes[pi]).await.as_ref() != Some(route_id) {
                refused.insert(*ri);
            }
        }
        for &pi in excepted.get(ri).map(Vec::as_slice).unwrap_or(&[]) {
            if answering_route(&rt, &probes[pi]).await.as_ref() == Some(route_id) {
                refused.insert(*ri);
            }
        }
    }
    for (ri, conds, excl) in changed {
        if refused.contains(&ri) {
            continue;
        }
        if let Some(r) = asm.routes.iter_mut().find(|r| r.id == out[ri].route) {
            let mut all = match r.when.take() {
                Some(ConditionSpec::All(v)) => v,
                Some(c) => vec![c],
                None => Vec::new(),
            };
            all.extend(conds.into_iter().map(|c| ConditionSpec::Not(Box::new(c))));
            r.when = Some(ConditionSpec::All(all));
        }
        out[ri].exclusions = excl;
    }
    Ok(())
}

/// A runtime holding only the generalised routes of `asm` (parametric routes, then class rules
/// in their precedence order).
fn generalised_runtime(
    asm: &Assembly,
    persona: &serde_json::Value,
    env: Arc<dyn Env>,
) -> Result<rsh_profile::Runtime, CompileError> {
    let mut only = asm.clone();
    only.routes
        .retain(|r| matches!(r.matcher, MatchSpec::Class(_) | MatchSpec::Parametric(_)));
    let (bundle, _) = only.bundle()?;
    crate::compiler::lab_runtime(Arc::new(bundle), persona.clone(), env)
}

/// Route that answers the first request of probe `p` in `rt`, if any.
async fn answering_route(rt: &rsh_profile::Runtime, p: &ProbeIr<'_>) -> Option<String> {
    let conn = ConnInfo {
        peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 40_000),
        local: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 80),
        transport: Transport::Tcp,
        decoy_id: "rsh-lab-exceptions".into(),
        session_id: "exceptions".into(),
        tls: p
            .runs
            .first()
            .and_then(|r| crate::compiler::plan::tls_of(&r.run)),
    };
    let view = p
        .exchanges
        .first()
        .and_then(|e| e.first())
        .map(|e| &e.view)?;
    let outcome = rt
        .respond(
            view,
            &RequestContext {
                conn: &conn,
                actor: None,
            },
        )
        .await;
    outcome.plan().map(|plan| plan.annotations.route_id.clone())
}

/// Longest byte sequence tried as an exception shape.
const MAX_SHAPE_LEN: usize = 3;
/// Most shapes excluded from one rule (the last one lists the remaining exception paths).
const MAX_SHAPES: usize = 8;

/// Request shapes that separate a rule's exceptions from the requests it answers in its own
/// form (`keep`): byte sequences of 1 to [`MAX_SHAPE_LEN`] bytes, each with a byte that is not
/// alphanumeric, found in the path of at least two exceptions and in no kept path (greedy: the
/// shape covering most uncovered exceptions first, then the shorter, then the smaller bytes).
/// Exceptions no shared shape covers are excluded by their exact paths. Every shape is derived
/// from the captured requests; nothing is assumed about which bytes a product normalises.
fn exclusion_shapes(
    exceptions: &[(String, Vec<u8>)],
    keep: &[Vec<u8>],
) -> Vec<(ConditionSpec, Exclusion)> {
    let lit = |b: &[u8]| ByteLit(b.to_vec());
    let mut out: Vec<(ConditionSpec, Exclusion)> = Vec::new();
    let mut left: Vec<usize> = (0..exceptions.len()).collect();
    while out.len() + 1 < MAX_SHAPES && left.len() >= 2 {
        let mut counts: BTreeMap<Vec<u8>, BTreeSet<usize>> = BTreeMap::new();
        for &i in &left {
            let path = &exceptions[i].1;
            for n in 1..=MAX_SHAPE_LEN {
                for w in path.windows(n) {
                    if w.iter().all(u8::is_ascii_alphanumeric) {
                        continue;
                    }
                    counts.entry(w.to_vec()).or_default().insert(i);
                }
            }
        }
        let best = counts
            .into_iter()
            .filter(|(g, covers)| {
                covers.len() >= 2 && !keep.iter().any(|k| crate::util::find(k, g).is_some())
            })
            .max_by(|(ga, ca), (gb, cb)| {
                ca.len()
                    .cmp(&cb.len())
                    .then_with(|| gb.len().cmp(&ga.len()))
                    .then_with(|| gb.cmp(ga))
            });
        let Some((gram, covers)) = best else {
            break;
        };
        out.push((
            ConditionSpec::Path(BytesMatchSpec {
                contains: Some(lit(&gram)),
                ..BytesMatchSpec::default()
            }),
            Exclusion {
                condition: format!("path contains {:?}", escape_bytes(&gram, 16)),
                covers: covers.iter().map(|&i| exceptions[i].0.clone()).collect(),
            },
        ));
        left.retain(|i| !covers.contains(i));
    }
    // The rest by exact path, unless a kept request has the same path.
    let rest: Vec<usize> = left
        .into_iter()
        .filter(|&i| !keep.iter().any(|k| *k == exceptions[i].1))
        .collect();
    if !rest.is_empty() {
        let mut paths: Vec<Vec<u8>> = rest.iter().map(|&i| exceptions[i].1.clone()).collect();
        paths.sort();
        paths.dedup();
        out.push((
            ConditionSpec::Path(BytesMatchSpec {
                one_of: Some(paths.iter().map(|p| lit(p)).collect()),
                ..BytesMatchSpec::default()
            }),
            Exclusion {
                condition: format!(
                    "path one of {}",
                    paths
                        .iter()
                        .map(|p| format!("{:?}", escape_bytes(p, 64)))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                covers: rest.iter().map(|&i| exceptions[i].0.clone()).collect(),
            },
        ));
    }
    out
}

/// Exceptions listed per class rule.
const MAX_EXCEPTIONS: usize = 64;

/// Precedence of a class rule, most specific first: whether it names a path (or target), then
/// the number of its conditions other than anomaly exclusions (its `when`, flattened one level).
fn specificity(r: &RouteSpec) -> (bool, usize) {
    let conds: &[ConditionSpec] = match &r.when {
        Some(ConditionSpec::All(v)) => v,
        Some(c) => std::slice::from_ref(c),
        None => &[],
    };
    let named = conds
        .iter()
        .any(|c| matches!(c, ConditionSpec::Path(_) | ConditionSpec::Target(_)));
    let n = conds
        .iter()
        .filter(|c| {
            !matches!(c, ConditionSpec::Not(x)
                if matches!(**x, ConditionSpec::Anomaly(_) | ConditionSpec::Path(_)))
        })
        .count();
    (named, n)
}

/// A family: source index and class name.
type FamilyKey = (usize, String);
/// Members of a family: (probe, candidate) indices.
type FamilyMembers = Vec<(usize, usize)>;
/// Members of a family by request (method, version, form).
type FamilyParts = BTreeMap<(Vec<u8>, Vec<u8>, Option<FormSpec>), FamilyMembers>;

/// Name of the part of family `class` with one request method and version: `class@METHOD`,
/// with the version appended when it is not HTTP/1.1. Bytes outside `[A-Za-z0-9._-]` become
/// `_` (the name feeds a route id and a latency class).
fn family_part(class: &str, method: &[u8], version: &[u8]) -> String {
    let clean = |b: &[u8]| -> String {
        b.iter()
            .take(32)
            .map(|&c| {
                if c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-') {
                    char::from(c)
                } else {
                    '_'
                }
            })
            .collect()
    };
    let mut name = format!("{class}@{}", clean(method));
    if version.is_empty() {
        name.push_str("@no-version");
    } else if version != b"HTTP/1.1" {
        name.push('@');
        name.push_str(&clean(version));
    }
    name
}

fn shared<T: PartialEq + Clone>(v: &[T]) -> Option<T> {
    let f = v.first()?;
    v.iter().all(|x| x == f).then(|| f.clone())
}

/// A `%` that two hexadecimal digits do not follow.
const BAD_ESCAPE: &str = r"(?-u)%(?:$|[^0-9A-Fa-f]|[0-9A-Fa-f](?:$|[^0-9A-Fa-f]))";

pub(crate) fn has_bad_escape(path: &[u8]) -> bool {
    path.iter().enumerate().any(|(i, &b)| {
        b == b'%'
            && !path
                .get(i + 1..i + 3)
                .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit))
    })
}

/// Conditions of a class rule: every request-line dimension (method, path, query, version) that
/// all members share, and the absence of every anomaly none of them has (`observed`: the
/// anomaly labels of every request in the compile; the parse anomalies `unparseable`,
/// `bad-version` and `missing-host` too when every member is well formed). A malformed escape in
/// the path is treated like an anomaly (`bad_escape`: some request of the compile has one):
/// members that all have it make a rule for such paths, members that never had it make a rule
/// that leaves them alone. The rule
/// generalises only over the dimensions its members vary in, the ones its held-out members
/// test: six listings of `/downloads/?<sort>` support a rule for `/downloads/` with any query,
/// not for every GET, and well-formed members support no rule for a malformed header.
pub(crate) fn class_conditions(
    views: &[HttpRequestView],
    observed: &BTreeSet<String>,
    bad_escape: bool,
) -> Vec<ConditionSpec> {
    let eq = |b: Vec<u8>| BytesMatchSpec {
        equals: Some(ByteLit(b)),
        ..BytesMatchSpec::default()
    };
    let mut when = Vec::new();
    if let Some(m) = shared(&views.iter().map(|v| v.method.to_vec()).collect::<Vec<_>>()) {
        when.push(ConditionSpec::Method(eq(m)));
    }
    let targets: Vec<(Vec<u8>, Option<Vec<u8>>)> = views
        .iter()
        .map(|v| {
            let (path, query) = split_target(&v.target);
            (path.to_vec(), query.map(<[u8]>::to_vec))
        })
        .collect();
    let escape = || BytesMatchSpec {
        regex: Some(BAD_ESCAPE.to_owned()),
        ..BytesMatchSpec::default()
    };
    if let Some(p) = shared(&targets.iter().map(|t| t.0.clone()).collect::<Vec<_>>()) {
        when.push(ConditionSpec::Path(eq(p)));
    } else if !targets.is_empty() && targets.iter().all(|t| has_bad_escape(&t.0)) {
        when.push(ConditionSpec::Path(escape()));
    } else if bad_escape && !targets.iter().any(|t| has_bad_escape(&t.0)) {
        when.push(ConditionSpec::Not(Box::new(ConditionSpec::Path(escape()))));
    }
    match shared(&targets.iter().map(|t| t.1.clone()).collect::<Vec<_>>()) {
        Some(Some(q)) => {
            when.push(ConditionSpec::QueryPresent(true));
            when.push(ConditionSpec::Query(eq(q)));
        }
        Some(None) => when.push(ConditionSpec::QueryPresent(false)),
        // Queries that differ in their values only: the rule is for those parameters, not for
        // whatever else may be asked of the path.
        None => {
            let names: Vec<Option<Vec<String>>> = targets
                .iter()
                .map(|t| t.1.as_deref().and_then(parameter_names))
                .collect();
            if let Some(Some(names)) = shared(&names) {
                let values: Vec<String> = names.iter().map(|n| format!("{n}=[^&]*")).collect();
                when.push(ConditionSpec::QueryPresent(true));
                when.push(ConditionSpec::Query(BytesMatchSpec {
                    regex: Some(format!("^{}$", values.join("&"))),
                    ..BytesMatchSpec::default()
                }));
            }
        }
    }
    if let Some(v) = shared(&views.iter().map(|v| v.version.to_vec()).collect::<Vec<_>>()) {
        when.push(ConditionSpec::Version(eq(v)));
    }
    if views.is_empty() {
        return when;
    }
    let mut absent: Vec<String> = Vec::new();
    if views.iter().all(|v| v.anomalies.is_empty()) {
        // Members are well-formed requests: so is everything the rule claims.
        absent.extend(["unparseable", "bad-version", "missing-host"].map(String::from));
    }
    for a in observed.iter().take(MAX_ABSENT_ANOMALIES) {
        if !absent.contains(a) && !views.iter().any(|v| v.anomalies.contains(a)) {
            absent.push(a.clone());
        }
    }
    for a in absent {
        when.push(ConditionSpec::Not(Box::new(ConditionSpec::Anomaly(a))));
    }
    when
}

/// Whether a generalised response form (see [`form_of`]) has status 404.
fn says_not_found(form: &str) -> bool {
    form.lines()
        .any(|l| l.starts_with("status: ") && l.split_whitespace().nth(2) == Some("404"))
}

/// Which members share the form that more than half of them, but not all, are answered in.
fn mostly(shapes: &[Option<String>]) -> Option<Vec<bool>> {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for shape in shapes.iter().flatten() {
        *counts.entry(shape).or_default() += 1;
    }
    let (most, n) = counts.into_iter().max_by_key(|c| c.1)?;
    (n * 2 > shapes.len() && n < shapes.len())
        .then(|| shapes.iter().map(|s| s.as_deref() == Some(most)).collect())
}

/// Names of a `name=value&…` query, when it is one and its names are plain words.
fn parameter_names(query: &[u8]) -> Option<Vec<String>> {
    query
        .split(|&b| b == b'&')
        .map(|pair| {
            let eq = pair.iter().position(|&b| b == b'=')?;
            let name = pair.get(..eq)?;
            let plain = !name.is_empty()
                && name
                    .iter()
                    .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
            plain.then(|| String::from_utf8_lossy(name).into_owned())
        })
        .collect()
}

/// Most anomaly labels a class rule excludes.
const MAX_ABSENT_ANOMALIES: usize = 64;

/// (probe, candidate, path segments) of a parametric-route member.
type SegMember = (usize, usize, Vec<Vec<u8>>);

/// Runs every proposal; accepted ones replace their members' routes in `asm`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn generalise(
    asm: &mut Assembly,
    route_members: &mut Vec<RouteMembers>,
    probes: &[ProbeIr<'_>],
    cands: &[Cand],
    cand_route: &HashMap<(usize, usize), usize>,
    sources: &[Source],
    layouts: &[Layout],
    persona: &serde_json::Value,
    failed: &HashSet<usize>,
    cfg: &CompilerConfig,
    env: Arc<dyn Env>,
) -> Result<Vec<ProposalReport>, CompileError> {
    let _ = cand_route;
    let mut out = Vec::new();
    // Single-request probes with a compiled, stateless candidate.
    let single: Vec<(usize, usize)> = cands
        .iter()
        .enumerate()
        .filter(|(_, c)| {
            c.exchange == 0
                && c.sets.is_empty()
                && !failed.contains(&c.probe)
                && probes
                    .get(c.probe)
                    .is_some_and(|p| p.reachable == 1 && !p.msgs.is_empty())
                && c.emitted.response.raw.is_none()
        })
        .map(|(ci, c)| (c.probe, ci))
        .collect();
    let mut taken: HashSet<usize> = HashSet::new();
    // Probes held out by accepted proposals: every later trial must still predict them.
    let mut regress: Vec<usize> = Vec::new();
    // Anomaly labels of every request in the compile, and whether any of them has a
    // malformed escape in its path.
    let observed: BTreeSet<String> = probes
        .iter()
        .flat_map(|p| p.exchanges.iter().flatten())
        .flat_map(|e| e.view.anomalies.iter().cloned())
        .collect();
    let observed_bad_escape = probes
        .iter()
        .flat_map(|p| p.exchanges.iter().flatten())
        .any(|e| has_bad_escape(split_target(&e.view.target).0));
    if cfg.generalise.class_rules {
        // A `class:` family is proposed per request method and version: a rule carries its
        // members' shared method and version, so a family that mixes them (a HEAD among GETs)
        // is several rules, each validated on its own held-out members.
        let mut by_class: BTreeMap<FamilyKey, FamilyParts> = BTreeMap::new();
        let form_of_probe = |pi: usize| {
            probes
                .get(pi)
                .and_then(|p| p.exchanges.first())
                .and_then(|e| e.first())
                .and_then(|e| forms::form_of(e, &cfg.forms))
        };
        for &(pi, ci) in &single {
            let p = &probes[pi];
            if let Some(class) = p.model.tags.iter().find_map(|t| t.strip_prefix("class:")) {
                let (method, version) = p
                    .exchanges
                    .first()
                    .and_then(|e| e.first())
                    .map(|e| (e.view.method.to_vec(), e.view.version.to_vec()))
                    .unwrap_or_default();
                by_class
                    .entry((p.src, class.to_owned()))
                    .or_default()
                    .entry((method, version, form_of_probe(pi)))
                    .or_default()
                    .push((pi, ci));
            }
        }
        let mut families: Vec<(FamilyKey, FamilyMembers)> = Vec::new();
        for ((src, class), parts) in by_class {
            let split = parts.len() > 1;
            let lines: Vec<(Vec<u8>, Vec<u8>)> =
                parts.keys().map(|k| (k.0.clone(), k.1.clone())).collect();
            for ((method, version, form), ms) in parts {
                let mut name = if split {
                    family_part(&class, &method, &version)
                } else {
                    class.clone()
                };
                let forms_of_line = lines
                    .iter()
                    .filter(|l| l.0 == method && l.1 == version)
                    .count();
                if let Some(form) = form.as_ref().filter(|_| forms_of_line > 1) {
                    name = format!("{name}.{}", forms::form_name(form));
                    // Forms the short name does not tell apart.
                    let mut n = 1;
                    while families.iter().any(|((s, f), _)| *s == src && *f == name) {
                        n += 1;
                        name = format!("{name}.{n}");
                    }
                }
                families.push(((src, name), ms));
            }
        }
        // Larger families first: of two rules that claim the same requests and answer them
        // differently, the one more probes support is the one kept.
        families.sort_by_key(|(_, ms)| std::cmp::Reverse(ms.len()));
        // A family whose members are not answered alike is proposed again per request path
        // (`part`): one existing path among missing ones is its own class.
        let mut queue: VecDeque<(FamilyKey, FamilyMembers, Option<Vec<u8>>)> =
            families.into_iter().map(|(k, ms)| (k, ms, None)).collect();
        while let Some(((src, class), ms, part)) = queue.pop_front() {
            if ms.len() < cfg.generalise.min_members {
                continue;
            }
            let label_pi: HashMap<String, usize> = ms
                .iter()
                .map(|&(pi, _)| (probes[pi].member(0), pi))
                .collect();
            let members: Vec<Member> = ms
                .iter()
                .map(|&(pi, ci)| Member {
                    pi,
                    ci,
                    label: probes[pi].member(0),
                    form: form_of(&probes[pi], &cands[ci], cfg.inline_body_max, None),
                })
                .collect();
            let views: Vec<_> = ms
                .iter()
                .filter_map(|&(pi, _)| {
                    probes[pi]
                        .exchanges
                        .first()
                        .and_then(|e| e.first())
                        .map(|e| e.view.clone())
                })
                .collect();
            let when = class_conditions(&views, &observed, observed_bad_escape);
            let set = sources
                .get(src)
                .map_or("", |s| s.analysis.corpus.set.as_str())
                .to_owned();
            let (family, rid) = match &part {
                Some(path) if path.is_empty() => (
                    format!("{class} answered mostly"),
                    ident(&format!("class.{set}.{class}.most")),
                ),
                Some(path) => (
                    format!("{class} path {}", escape_bytes(path, 40)),
                    ident(&format!(
                        "class.{set}.{class}.p{}",
                        sha256_hex(path).get(..8).unwrap_or("")
                    )),
                ),
                None => (class.clone(), ident(&format!("class.{set}.{class}"))),
            };
            let latency = rid.clone();
            let make = |em: &Emitted, c: &Cand| RouteSpec {
                id: rid.clone(),
                layer: None,
                matcher: MatchSpec::Class(ClassMatchSpec {
                    validated: true,
                    validation: Some("rsh-lab hold-out validation through the runtime".into()),
                }),
                when: Some(ConditionSpec::All(when.clone())),
                priority: 0,
                response: em.response.clone(),
                latency: Some(latency.clone()),
                vars: c.vars.clone(),
                events: Vec::new(),
                signature: None,
                stage: None,
                handoff: false,
                evidence: Some(format!("class:{class}")),
                before_body: c.before_body.map(|body| BeforeBodySpec { body }),
                forms: Vec::new(),
            };
            let shapes: Vec<Option<String>> = members
                .iter()
                .map(|m| m.form.as_ref().ok().map(|f| f.0.clone()))
                .collect();
            let r = try_family(
                "class",
                &family,
                members,
                &make,
                asm,
                route_members,
                probes,
                cands,
                sources,
                layouts,
                persona,
                cfg,
                &regress,
                env.clone(),
            )
            .await?;
            if r.accepted {
                taken.extend(ms.iter().map(|m| m.0));
                regress.extend(r.held_out.iter().filter_map(|l| label_pi.get(l).copied()));
            } else if part.is_none() {
                let mut by_path: BTreeMap<Vec<u8>, FamilyMembers> = BTreeMap::new();
                for &(pi, ci) in &ms {
                    let path = probes[pi]
                        .exchanges
                        .first()
                        .and_then(|e| e.first())
                        .map(|e| split_target(&e.view.target).0.to_vec())
                        .unwrap_or_default();
                    by_path.entry(path).or_default().push((pi, ci));
                }
                if by_path.len() > 1 {
                    for (path, pm) in by_path.into_iter().rev() {
                        if pm.len() >= cfg.generalise.min_members && !path.is_empty() {
                            queue.push_front(((src, class.clone()), pm, Some(path)));
                        }
                    }
                }
                // Tried before the paths: the way more than half the family is answered, by
                // itself (an empty path marks it). The others keep their own routes, and the
                // rule excludes the shapes that set them apart.
                // Members of one path are the business of that path's part.
                let path_of_probe = |pi: usize| {
                    probes
                        .get(pi)
                        .and_then(|p| p.exchanges.first())
                        .and_then(|e| e.first())
                        .map(|e| split_target(&e.view.target).0.to_vec())
                };
                // Only for a missing page. A rule that stands for part of a family answers
                // requests of the other part too, ones nobody asked: it may say "not found"
                // there, never that something exists.
                let missing: Vec<Option<String>> = shapes
                    .iter()
                    .map(|s| s.clone().filter(|form| says_not_found(form)))
                    .collect();
                let most = mostly(&missing)
                    .map(|keep| ms.iter().zip(keep).filter(|m| m.1).map(|m| *m.0).collect())
                    .filter(|m: &FamilyMembers| {
                        m.len() >= cfg.generalise.min_members
                            && m.iter()
                                .map(|&(pi, _)| path_of_probe(pi))
                                .collect::<BTreeSet<_>>()
                                .len()
                                > 1
                    });
                if let Some(most) = most {
                    queue.push_front(((src, class.clone()), most, Some(Vec::new())));
                }
            }
            out.push(r);
        }
    }
    if cfg.generalise.parametric {
        // Probes with exact keys, same method and version, same number of path segments, that
        // differ in exactly one segment.
        let mut groups: BTreeMap<String, Vec<SegMember>> = BTreeMap::new();
        for &(pi, ci) in &single {
            if taken.contains(&pi) {
                continue;
            }
            let KeyPlan::Exact { method, target } = &cands[ci].key else {
                continue;
            };
            let (path, query) = split_target(target);
            if query.is_some() || !path.starts_with(b"/") {
                continue;
            }
            let segs: Vec<Vec<u8>> = path.split(|&b| b == b'/').map(<[u8]>::to_vec).collect();
            let version = probes[pi]
                .exchanges
                .first()
                .and_then(|e| e.first())
                .map(|e| e.view.version.to_vec())
                .unwrap_or_default();
            let form = probes[pi]
                .exchanges
                .first()
                .and_then(|e| e.first())
                .and_then(|e| forms::form_of(e, &cfg.forms));
            groups
                .entry(format!(
                    "{} {} {} {} {form:?}",
                    probes[pi].src,
                    hex::encode(method),
                    hex::encode(&version),
                    segs.len()
                ))
                .or_default()
                .push((pi, ci, segs));
        }
        for (_, g) in groups {
            if g.len() < cfg.generalise.min_members {
                continue;
            }
            let nseg = g[0].2.len();
            let differing: Vec<usize> = (0..nseg)
                .filter(|&i| {
                    shared(&g.iter().map(|x| x.2.get(i).cloned()).collect::<Vec<_>>()).is_none()
                })
                .collect();
            let [di] = differing.as_slice() else { continue };
            let di = *di;
            // Common prefix and suffix of the differing segment stay literal.
            let vals: Vec<&Vec<u8>> = g.iter().filter_map(|x| x.2.get(di)).collect();
            let minlen = vals.iter().map(|v| v.len()).min().unwrap_or(0);
            let mut pre = 0;
            while pre < minlen && vals.iter().all(|v| v.get(pre) == vals[0].get(pre)) {
                pre += 1;
            }
            let mut suf = 0;
            while suf < minlen - pre
                && vals
                    .iter()
                    .all(|v| v.get(v.len() - 1 - suf) == vals[0].get(vals[0].len() - 1 - suf))
            {
                suf += 1;
            }
            let lit_ok = |b: &[u8]| {
                b.iter()
                    .all(|c| c.is_ascii_graphic() && *c != b'{' && *c != b'}')
            };
            let segs0 = &g[0].2;
            if !segs0.iter().enumerate().all(|(i, s)| i == di || lit_ok(s)) {
                continue;
            }
            let prefix = vals[0].get(..pre).unwrap_or(&[]).to_vec();
            let suffix = vals[0].get(vals[0].len() - suf..).unwrap_or(&[]).to_vec();
            if !lit_ok(&prefix) || !lit_ok(&suffix) {
                continue;
            }
            let pattern: String = segs0
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    if i == di {
                        format!(
                            "{}{{p}}{}",
                            String::from_utf8_lossy(&prefix),
                            String::from_utf8_lossy(&suffix)
                        )
                    } else {
                        String::from_utf8_lossy(s).into_owned()
                    }
                })
                .collect::<Vec<_>>()
                .join("/");
            let members: Vec<Member> = g
                .iter()
                .map(|(pi, ci, segs)| {
                    let seg = segs.get(di).cloned().unwrap_or_default();
                    let mid = seg
                        .get(pre..seg.len().saturating_sub(suf))
                        .unwrap_or(&[])
                        .to_vec();
                    Member {
                        pi: *pi,
                        ci: *ci,
                        label: probes[*pi].member(0),
                        form: form_of(
                            &probes[*pi],
                            &cands[*ci],
                            cfg.inline_body_max,
                            Some((&mid, "p")),
                        ),
                    }
                })
                .collect();
            let method = match &cands[g[0].1].key {
                KeyPlan::Exact { method, .. }
                | KeyPlan::Rendered { method, .. }
                | KeyPlan::Param { method, .. }
                | KeyPlan::AnyQuery { method, .. } => method.clone(),
                // Groups are formed from exact keys only.
                KeyPlan::Limit { .. } | KeyPlan::Timeout { .. } | KeyPlan::TargetPattern { .. } => {
                    continue;
                }
            };
            let p0 = &probes[g[0].0];
            let rid = ident(&format!("param.{}.{}", p0.set, pattern.replace('/', "_")));
            let latency = rid.clone();
            let make = |em: &Emitted, c: &Cand| RouteSpec {
                id: rid.clone(),
                layer: None,
                matcher: MatchSpec::Parametric(ParametricMatchSpec {
                    method: Some(BytesMatchSpec {
                        equals: Some(ByteLit(method.clone())),
                        ..BytesMatchSpec::default()
                    }),
                    path: pattern.clone(),
                    normalise: Vec::new(),
                    case_insensitive: false,
                    query: Some(BytesMatchSpec {
                        length: Some(rsh_profile::spec::RangeSpec {
                            min: None,
                            max: Some(0),
                        }),
                        ..BytesMatchSpec::default()
                    }),
                }),
                when: None,
                priority: 0,
                response: em.response.clone(),
                latency: Some(latency.clone()),
                vars: c.vars.clone(),
                events: Vec::new(),
                signature: None,
                stage: None,
                handoff: false,
                evidence: Some(format!("parametric {pattern}")),
                before_body: c.before_body.map(|body| BeforeBodySpec { body }),
                forms: Vec::new(),
            };
            let r = try_family(
                "parametric",
                &pattern,
                members,
                &make,
                asm,
                route_members,
                probes,
                cands,
                sources,
                layouts,
                persona,
                cfg,
                &regress,
                env.clone(),
            )
            .await?;
            if r.accepted {
                taken.extend(g.iter().map(|x| x.0));
            }
            out.push(r);
        }
    }
    class_exceptions(
        asm,
        route_members,
        probes,
        cands,
        &single,
        &taken,
        persona,
        cfg.inline_body_max,
        &mut out,
        env,
    )
    .await?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(target: &str) -> HttpRequestView {
        HttpRequestView::new("GET", target.as_bytes().to_vec()).with_version("HTTP/1.1")
    }

    fn eq(b: &str) -> BytesMatchSpec {
        BytesMatchSpec {
            equals: Some(ByteLit(b.as_bytes().to_vec())),
            ..BytesMatchSpec::default()
        }
    }

    #[test]
    fn a_class_rule_keeps_what_its_members_share() {
        let none = BTreeSet::new();
        // One path, varying queries: the rule is for that path, with any query.
        let listing = class_conditions(
            &[
                view("/downloads/?C=M;O=A"),
                view("/downloads/?F=0"),
                view("/downloads/?V=1"),
            ],
            &none,
            false,
        );
        assert!(listing.contains(&ConditionSpec::Path(eq("/downloads/"))));
        assert!(listing.contains(&ConditionSpec::Method(eq("GET"))));
        assert!(listing.contains(&ConditionSpec::Version(eq("HTTP/1.1"))));
        assert!(
            !listing
                .iter()
                .any(|c| matches!(c, ConditionSpec::Query(_) | ConditionSpec::QueryPresent(_)))
        );
        // Varying paths, none with a query: any path, no query.
        let missing = class_conditions(
            &[view("/a1.html"), view("/b2/c.php"), view("/x")],
            &none,
            false,
        );
        assert!(!missing.iter().any(|c| matches!(c, ConditionSpec::Path(_))));
        assert!(missing.contains(&ConditionSpec::QueryPresent(false)));
        assert!(missing.iter().any(|c| matches!(c, ConditionSpec::Not(_))));
        // One path, one parameter with varying values: that parameter, whatever its value.
        let search = class_conditions(
            &[view("/?s=test"), view("/?s=x%20y"), view("/?s=")],
            &none,
            false,
        );
        assert!(search.contains(&ConditionSpec::QueryPresent(true)));
        assert!(search.contains(&ConditionSpec::Query(BytesMatchSpec {
            regex: Some("^s=[^&]*$".into()),
            ..BytesMatchSpec::default()
        })));
        // Varying paths, one query: that query, present.
        let query = class_conditions(&[view("/a?x=1"), view("/b?x=1")], &none, false);
        assert!(query.contains(&ConditionSpec::QueryPresent(true)));
        assert!(query.contains(&ConditionSpec::Query(eq("x=1"))));
        // An anomalous member: no well-formedness conditions; absolute form keys the path.
        let odd = class_conditions(
            &[
                view("http://h.example/p").with_anomaly("bad-version"),
                view("http://other.example/p"),
            ],
            &none,
            false,
        );
        assert!(odd.contains(&ConditionSpec::Path(eq("/p"))));
        assert!(!odd.iter().any(|c| matches!(c, ConditionSpec::Not(_))));
        assert!(class_conditions(&[], &none, false).is_empty());
    }

    #[test]
    fn a_class_rule_excludes_the_anomalies_its_members_never_had() {
        let observed: BTreeSet<String> = ["header-no-colon", "bad-version", "obs-fold"]
            .map(String::from)
            .into_iter()
            .collect();
        let not = |a: &str| ConditionSpec::Not(Box::new(ConditionSpec::Anomaly(a.into())));
        let when = class_conditions(
            &[
                view("/a").with_anomaly("obs-fold"),
                view("/b"),
                view("/c").with_anomaly("obs-fold"),
            ],
            &observed,
            false,
        );
        assert!(when.contains(&not("header-no-colon")));
        assert!(when.contains(&not("bad-version")));
        // A member had it: the rule covers it.
        assert!(!when.contains(&not("obs-fold")));
        // Not every member is well formed: no blanket well-formedness conditions.
        assert!(!when.contains(&not("missing-host")));
        // Clean members: the baseline labels once each, then the observed ones.
        let clean = class_conditions(&[view("/a"), view("/b")], &observed, false);
        let nots = clean
            .iter()
            .filter(|c| matches!(c, ConditionSpec::Not(_)))
            .count();
        assert_eq!(nots, 5, "{clean:?}");
    }

    /// Members with a malformed escape make a rule for such paths only: a rule for any path
    /// would answer every unknown one with their refusal.
    #[test]
    fn a_malformed_escape_is_a_condition_of_its_own() {
        let none = BTreeSet::new();
        let escape = ConditionSpec::Path(BytesMatchSpec {
            regex: Some(BAD_ESCAPE.to_owned()),
            ..BytesMatchSpec::default()
        });
        let not = ConditionSpec::Not(Box::new(escape.clone()));
        let bad = class_conditions(&[view("/%zz"), view("/%q1"), view("/a%2")], &none, true);
        assert!(bad.contains(&escape), "{bad:?}");
        let fine = class_conditions(&[view("/a%20b"), view("/x")], &none, true);
        assert!(fine.contains(&not), "{fine:?}");
        assert!(!fine.contains(&escape));
        // Mixed members, or a compile that never saw one: no word about it.
        let mixed = class_conditions(&[view("/%zz"), view("/x")], &none, true);
        assert!(!mixed.contains(&not) && !mixed.contains(&escape));
        let unseen = class_conditions(&[view("/a"), view("/b")], &none, false);
        assert!(!unseen.contains(&not));
        let regex = regex::bytes::Regex::new(BAD_ESCAPE).unwrap();
        for (path, bad) in [
            ("/%zz", true),
            ("/a%2", true),
            ("/%", true),
            ("/a%2G", true),
            ("/a%20", false),
            ("/%2e%2E/", false),
        ] {
            assert_eq!(has_bad_escape(path.as_bytes()), bad, "{path}");
            assert_eq!(regex.is_match(path.as_bytes()), bad, "{path}");
        }
    }

    #[test]
    fn a_rule_that_names_a_path_takes_precedence() {
        let rule = |when: Vec<ConditionSpec>| RouteSpec {
            id: "r".into(),
            layer: None,
            matcher: MatchSpec::Class(ClassMatchSpec {
                validated: true,
                validation: None,
            }),
            when: Some(ConditionSpec::All(when)),
            priority: 0,
            response: serde_yaml_ng::from_str("silent: true").unwrap_or_else(|e| panic!("{e}")),
            latency: None,
            vars: Default::default(),
            events: Vec::new(),
            signature: None,
            stage: None,
            handoff: false,
            evidence: None,
            before_body: None,
            forms: Vec::new(),
        };
        let not = |a: &str| ConditionSpec::Not(Box::new(ConditionSpec::Anomaly(a.into())));
        let broad = rule(vec![
            ConditionSpec::Method(eq("GET")),
            ConditionSpec::QueryPresent(false),
            ConditionSpec::Version(eq("HTTP/1.1")),
            not("a"),
            not("b"),
            not("c"),
            not("d"),
        ]);
        let named = rule(vec![
            ConditionSpec::Method(eq("GET")),
            ConditionSpec::Path(eq("/downloads/")),
        ]);
        assert!(specificity(&named) > specificity(&broad));
        assert_eq!(specificity(&broad), (false, 3));
        // The same requests claimed with another answer: one of the two is wrong.
        let mut refused = broad.clone();
        refused.response = serde_yaml_ng::from_str("status: HTTP/1.1 400 Bad Request")
            .unwrap_or_else(|e| {
                panic!("{e}");
            });
        assert!(contradicts(&broad, &refused));
        assert!(!contradicts(&broad, &broad.clone()));
        let mut elsewhere = refused.clone();
        elsewhere.when = named.when.clone();
        assert!(!contradicts(&broad, &elsewhere));
    }

    #[test]
    fn family_parts_are_named_by_method_and_version() {
        assert_eq!(family_part("notfound", b"GET", b"HTTP/1.1"), "notfound@GET");
        assert_eq!(family_part("limits", b"GET", b""), "limits@GET@no-version");
        assert_eq!(
            family_part("version", b"GET", b"HTTP/1.0"),
            "version@GET@HTTP_1.0"
        );
        assert_eq!(family_part("odd", b"G\x00T /", b"HTTP/1.1"), "odd@G_T__");
        assert!(family_part("x", &[b'A'; 500], b"HTTP/1.1").len() <= 40);
    }
}
