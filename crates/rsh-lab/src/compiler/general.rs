//! Generalisation (docs/03 §4.4): class rules for `class:` families and parametric routes for
//! probes that differ in one path segment. A proposal is accepted only if, compiled from a
//! training subset, it predicts the held-out members through the real runtime (differ passes)
//! and reproduces every member. Rejected proposals keep the exact routes and are reported with
//! a counter-example.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use rsh_base::Env;
use rsh_profile::spec::{
    BeforeBodySpec, BytesMatchSpec, ClassMatchSpec, ConditionSpec, MatchSpec, ParametricMatchSpec,
    RouteSpec,
};
use rsh_profile::{ByteLit, HttpRequestView};
use serde::{Deserialize, Serialize};

use crate::compiler::emit::{Emitted, FieldExpr, emit};
use crate::compiler::generate::split_target;
use crate::compiler::ir::{MsgIr, PartIr};
use crate::compiler::plan::{Cand, KeyPlan, ProbeIr};
use crate::compiler::predict::Layout;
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
    /// Candidate whose exemplar the route was emitted from, and the emission.
    #[serde(skip)]
    pub exemplar_cand: Option<usize>,
    #[serde(skip)]
    pub emitted: Option<Emitted>,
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
    let msg = p.msgs.get(c.exchange).ok_or("silent response")?;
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
        exemplar_cand: None,
        emitted: None,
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
    let route = make_route(&em0, &cands[first.ci]);
    report.route = route.id.clone();
    // Trial bundle: family routes out, the proposal in.
    let fam: HashSet<(usize, usize)> = members
        .iter()
        .map(|m| (m.pi, cands[m.ci].exchange))
        .collect();
    let mut trial = asm.clone();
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
    trial.routes.push(route.clone());
    trial_members.push((
        route.id.clone(),
        fam.iter().copied().collect(),
        kind.to_owned(),
    ));
    // (b) Hold-out: predict the held-out members through the runtime.
    let sel = |ids: &[usize]| -> Vec<HashSet<String>> {
        let mut v = vec![HashSet::new(); sources.len()];
        for &i in ids {
            let p = &probes[members[i].pi];
            if let Some(s) = v.get_mut(p.src) {
                s.insert(p.model.probe.clone());
            }
        }
        v
    };
    for (stage, ids) in [("held-out", held.clone()), ("member", idx.clone())] {
        let probes_sel = sel(&ids);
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
    report.accepted = true;
    report.reason = format!(
        "trained on {} member(s); {} held-out member(s) predicted through the runtime and every member reproduced (differ passed)",
        train.len(),
        held.len()
    );
    report.exemplar_cand = Some(first.ci);
    report.emitted = Some(em0);
    *asm = trial;
    *route_members = trial_members;
    Ok(report)
}

/// A family: source index and class name.
type FamilyKey = (usize, String);
/// Members of a family: (probe, candidate) indices.
type FamilyMembers = Vec<(usize, usize)>;
/// Members of a family by request (method, version).
type FamilyParts = BTreeMap<(Vec<u8>, Vec<u8>), FamilyMembers>;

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

/// Conditions of a class rule: every request-line dimension (method, path, query, version) that
/// all members share, and the absence of the parse anomalies none of them has. The rule
/// generalises only over the dimensions its members vary in, the ones its held-out members
/// test: six listings of `/downloads/?<sort>` support a rule for `/downloads/` with any query,
/// not for every GET.
pub(crate) fn class_conditions(views: &[HttpRequestView]) -> Vec<ConditionSpec> {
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
    if let Some(p) = shared(&targets.iter().map(|t| t.0.clone()).collect::<Vec<_>>()) {
        when.push(ConditionSpec::Path(eq(p)));
    }
    match shared(&targets.iter().map(|t| t.1.clone()).collect::<Vec<_>>()) {
        Some(Some(q)) => {
            when.push(ConditionSpec::QueryPresent(true));
            when.push(ConditionSpec::Query(eq(q)));
        }
        Some(None) => when.push(ConditionSpec::QueryPresent(false)),
        None => {}
    }
    if let Some(v) = shared(&views.iter().map(|v| v.version.to_vec()).collect::<Vec<_>>()) {
        when.push(ConditionSpec::Version(eq(v)));
    }
    if !views.is_empty() && views.iter().all(|v| v.anomalies.is_empty()) {
        // Members are well-formed requests: so is everything the rule claims.
        for a in ["unparseable", "bad-version", "missing-host"] {
            when.push(ConditionSpec::Not(Box::new(ConditionSpec::Anomaly(
                a.into(),
            ))));
        }
    }
    when
}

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
    if cfg.generalise.class_rules {
        // A `class:` family is proposed per request method and version: a rule carries its
        // members' shared method and version, so a family that mixes them (a HEAD among GETs)
        // is several rules, each validated on its own held-out members.
        let mut by_class: BTreeMap<FamilyKey, FamilyParts> = BTreeMap::new();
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
                    .entry((method, version))
                    .or_default()
                    .push((pi, ci));
            }
        }
        let mut families: Vec<(FamilyKey, FamilyMembers)> = Vec::new();
        for ((src, class), parts) in by_class {
            let split = parts.len() > 1;
            for ((method, version), ms) in parts {
                let name = if split {
                    family_part(&class, &method, &version)
                } else {
                    class.clone()
                };
                families.push(((src, name), ms));
            }
        }
        for ((src, class), ms) in families {
            if ms.len() < cfg.generalise.min_members {
                continue;
            }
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
            let when = class_conditions(&views);
            let set = sources
                .get(src)
                .map_or("", |s| s.analysis.corpus.set.as_str())
                .to_owned();
            let rid = ident(&format!("class.{set}.{class}"));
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
            };
            let r = try_family(
                "class",
                &class,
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
                env.clone(),
            )
            .await?;
            if r.accepted {
                taken.extend(ms.iter().map(|m| m.0));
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
            groups
                .entry(format!(
                    "{} {} {} {}",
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
                | KeyPlan::Param { method, .. } => method.clone(),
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
                env.clone(),
            )
            .await?;
            out.push(r);
        }
    }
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
        // One path, varying queries: the rule is for that path, with any query.
        let listing = class_conditions(&[
            view("/downloads/?C=M;O=A"),
            view("/downloads/?F=0"),
            view("/downloads/?V=1"),
        ]);
        assert!(listing.contains(&ConditionSpec::Path(eq("/downloads/"))));
        assert!(listing.contains(&ConditionSpec::Method(eq("GET"))));
        assert!(listing.contains(&ConditionSpec::Version(eq("HTTP/1.1"))));
        assert!(
            !listing
                .iter()
                .any(|c| matches!(c, ConditionSpec::Query(_) | ConditionSpec::QueryPresent(_)))
        );
        // Varying paths, none with a query: any path, no query.
        let missing = class_conditions(&[view("/a1.html"), view("/b2/c.php"), view("/x")]);
        assert!(!missing.iter().any(|c| matches!(c, ConditionSpec::Path(_))));
        assert!(missing.contains(&ConditionSpec::QueryPresent(false)));
        assert!(missing.iter().any(|c| matches!(c, ConditionSpec::Not(_))));
        // Varying paths, one query: that query, present.
        let query = class_conditions(&[view("/a?x=1"), view("/b?x=1")]);
        assert!(query.contains(&ConditionSpec::QueryPresent(true)));
        assert!(query.contains(&ConditionSpec::Query(eq("x=1"))));
        // An anomalous member: no well-formedness conditions; absolute form keys the path.
        let odd = class_conditions(&[
            view("http://h.example/p").with_anomaly("bad-version"),
            view("http://other.example/p"),
        ]);
        assert!(odd.contains(&ConditionSpec::Path(eq("/p"))));
        assert!(!odd.iter().any(|c| matches!(c, ConditionSpec::Not(_))));
        assert!(class_conditions(&[]).is_empty());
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
