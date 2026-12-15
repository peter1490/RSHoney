//! Synthetic population: one operator among ten thousand scanner requests ranks first.

mod common;

use common::*;
use rsh_novelty::{RouteMatch, SourceClass, UpdateKind};

/// Fifty list entries a scanner walks. Some carry generic attack shapes (traversal, an
/// expression placeholder, a shell chain) that many scanners send every day.
fn scanner_list() -> Vec<String> {
    let mut v = Vec::new();
    for i in 0..40 {
        v.push(format!("/app{i}/login.php"));
    }
    v.push("/cgi-bin/view?file=../../../../etc/passwd".into());
    v.push("/static/..%2f..%2f..%2fetc/passwd".into());
    v.push("/search?q=${a.b}".into());
    v.push("/ping?host=127.0.0.1;id".into());
    v.push("/.env".into());
    v.push("/.git/config".into());
    v.push("/server-status".into());
    v.push("/api/v1/users?id=1'%20or%20'1'='1".into());
    v.push("/wp-admin/install.php".into());
    v.push("/phpinfo.php".into());
    v
}

#[test]
fn operator_ranks_first_among_ten_thousand_scanner_requests() {
    let mut e = engine();
    let list = scanner_list();
    let mut t = 1_000_000u64;
    let mut n = 0u64;
    let mut created_by_scanners = 0usize;
    let mut op_candidate = None;
    // A sprayer sends one generic probe first: at first sight it is rare, focused and
    // pre-authentication, so it is queued.
    let sctx = Ctx::new("vendor-vpn", "198.51.100.200").pre_auth().edge();
    let ups = e.observe(&http("spray-0", t, &get("/ping?host=127.0.0.1;id"), &sctx));
    created_by_scanners += ups
        .iter()
        .filter(|u| matches!(u.kind, UpdateKind::Created { .. }))
        .count();
    let spray_candidate = ups.first().map(|u| u.candidate.clone());
    for s in 0..200u32 {
        let src = format!("10.{}.{}.{}", s / 250, s % 250, 7);
        let class = if s % 2 == 0 {
            SourceClass::CommodityBot
        } else {
            SourceClass::Unknown
        };
        // Each scanner walks the list from a different starting point.
        for k in 0..list.len() {
            let i = (k + s as usize) % list.len();
            let path = &list[i];
            let mut ctx = Ctx::new("vendor-vpn", &src)
                .class(class)
                .decoy(&format!("d{}", s % 20))
                .pre_auth()
                .edge();
            if path.contains("passwd") || path.contains("'1'='1") {
                ctx = ctx.signature("ids:generic-probe");
            }
            if i < 40 {
                ctx = ctx.route(RouteMatch::Miss);
            }
            let id = format!("s{s}-{i}");
            let ups = e.observe(&http(&id, t, &get(path), &ctx));
            created_by_scanners += ups
                .iter()
                .filter(|u| matches!(u.kind, UpdateKind::Created { .. }))
                .count();
            t += 50;
            n += 1;
            // The operator arrives in the middle of the scanning.
            if n == 5_000 || n == 5_001 {
                let octx = Ctx::new("vendor-vpn", "203.0.113.77")
                    .pre_auth()
                    .edge()
                    .decoy("d3");
                let raw = operator_request(&format!("k{n}z"), 7);
                let ups = e.observe(&http(&format!("op-{n}"), t, &raw, &octx));
                if let Some(u) = ups
                    .iter()
                    .find(|u| matches!(u.kind, UpdateKind::Created { .. }))
                {
                    op_candidate = Some(u.candidate.clone());
                }
            }
        }
    }
    assert_eq!(n, 10_000);
    // The scanner shapes are strong enough to be queued at first sight: rescoring with
    // breadth and spread is what puts them below the operator.
    assert!(
        created_by_scanners > 0,
        "the population must contain early scanner candidates"
    );
    e.tick(rsh_novelty::Millis(t));
    let op = op_candidate.expect("operator request became a candidate");
    let ranked = e.ranked();
    assert!(!ranked.is_empty());
    let top = ranked[0];
    assert_eq!(
        top.id, op,
        "top candidate: {} ({:.1})\n{}",
        top.template_text, top.score.total, top.score.explanation
    );
    let opc = e.candidate(&op).unwrap();
    assert_eq!(opc.count, 2, "both operator requests grouped");
    // The sprayed probe was queued at first sight, then repeated by every walker: rescoring
    // put it below the operator.
    let spray = e
        .candidate(spray_candidate.as_deref().expect("spray candidate"))
        .unwrap();
    assert!(
        spray.count > 200,
        "walkers' copies grouped into the probe's candidate"
    );
    assert!(
        spray.score.total < opc.score.total - 10.0,
        "{}",
        spray.score.explanation
    );
    // Scanner candidates score clearly below once breadth is known.
    for c in ranked.iter().skip(1) {
        assert!(c.score.total < opc.score.total);
    }
    // The breakdown names the reasons.
    let text = &opc.score.explanation;
    assert!(text.contains("serialised"), "{text}");
    eprintln!(
        "scanner candidates created: {created_by_scanners}; active: {}; top score {:.1}",
        ranked.len(),
        opc.score.total
    );
}
