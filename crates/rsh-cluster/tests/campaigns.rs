//! Campaign detection, continuity, end and resumption under `rsh_base::TestEnv`.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use rsh_base::TestEnv;
use rsh_cluster::*;

const HOUR: u64 = 3600;
const DAY: u64 = 86_400;

fn activity(vuln: &str, tool: &str, stage: Stage) -> Activity {
    Activity {
        products: vec!["edge-vpn".into()],
        vulns: vec![vuln.into()],
        techniques: vec!["T1190".into()],
        tools: vec![tool.into()],
        stage: Some(stage),
        ..Activity::default()
    }
}

fn act(s: &str, secs: u64, a: Activity) -> Observation {
    obs(s, secs).with_activity(a)
}

fn engine_at() -> (Arc<TestEnv>, Clusterer) {
    let env = env();
    let c = Clusterer::new(ClusterConfig::default(), env.clone()).unwrap();
    (env, c)
}

fn started(events: &[ChangeEvent]) -> Vec<CampaignId> {
    events
        .iter()
        .filter_map(|e| match &e.change {
            Change::CampaignStarted { campaign, .. } => Some(campaign.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn campaign_lifecycle_with_resumption() {
    let (env, mut c) = engine_at();
    // First probe starts a campaign.
    let r = ingest(
        &mut c,
        act("s1", 0, activity("cve-2026-0001", "loader-x", Stage::Check)),
    );
    let ids = started(&r.changes);
    assert_eq!(ids.len(), 1);
    let cmp = ids[0].clone();
    // The same source exploiting an hour later continues it.
    let r = ingest(
        &mut c,
        act(
            "s1",
            HOUR,
            activity("CVE-2026-0001", "loader-x", Stage::Trigger),
        ),
    );
    assert!(started(&r.changes).is_empty());
    // An unrelated source with the same rare tool joins, as an operator.
    let r = ingest(
        &mut c,
        act(
            "s2",
            2 * HOUR,
            activity("CVE-2026-0001", "Loader-X", Stage::Execution),
        ),
    );
    assert!(started(&r.changes).is_empty());
    let s2 = actor(&c, "s2");
    assert!(r.changes.iter().any(|e| matches!(&e.change,
        Change::CampaignActorJoined { campaign, actor, role: CampaignRole::Operator } if *campaign == cmp && *actor == s2)));
    // Same vulnerability, different hands: a separate campaign.
    let r = ingest(
        &mut c,
        act(
            "s3",
            3 * HOUR,
            activity("CVE-2026-0001", "other-kit", Stage::Check),
        ),
    );
    let other = started(&r.changes);
    assert_eq!(other.len(), 1);
    assert_ne!(other[0], cmp);

    let v = c.campaign(&cmp).unwrap();
    assert!(v.ongoing);
    assert_eq!(v.start, at(0));
    assert_eq!(v.last_seen, at(2 * HOUR));
    assert_eq!(v.vulns, vec!["CVE-2026-0001".to_string()]);
    assert_eq!(v.themes, vec![Theme::Vuln("CVE-2026-0001".into())]);
    assert_eq!(v.techniques, vec!["T1190".to_string()]);
    assert_eq!(v.actors.len(), 2);
    assert!(v.actors[0].originator);
    assert_eq!(v.actors[0].role, CampaignRole::Exploiter);
    assert_eq!(v.actors[1].role, CampaignRole::Operator);

    // Quiet for more than a week: ended.
    env.advance(Duration::from_secs(8 * DAY));
    let ended = c.tick();
    assert_eq!(kinds(&ended), vec!["campaign_ended", "campaign_ended"]);
    let v = c.campaign(&cmp).unwrap();
    assert!(!v.ongoing);
    assert_eq!(v.end, Some(at(2 * HOUR)));
    assert!(c.tick().is_empty(), "ending is announced once");

    // Back after three weeks with the same tool from a fresh address: resumed.
    let r = ingest(
        &mut c,
        act(
            "s4",
            21 * DAY,
            activity("CVE-2026-0001", "loader-x", Stage::Check),
        ),
    );
    let resumed: Vec<_> = r
        .changes
        .iter()
        .filter_map(|e| match &e.change {
            Change::CampaignResumed {
                campaign,
                quiet_secs,
                ..
            } => Some((campaign.clone(), *quiet_secs)),
            _ => None,
        })
        .collect();
    assert_eq!(resumed, vec![(cmp.clone(), 21 * DAY - 2 * HOUR)]);
    let v = c.campaign(&cmp).unwrap();
    assert!(v.ongoing);
    assert_eq!(v.resumptions.len(), 1);
    assert_eq!(v.resumptions[0].quiet_from, at(2 * HOUR));
    assert_eq!(v.resumptions[0].resumed_at, at(21 * DAY));

    // Beyond the resume horizon the same theme starts a new campaign.
    let r = ingest(
        &mut c,
        act(
            "s4",
            250 * DAY,
            activity("CVE-2026-0001", "loader-x", Stage::Check),
        ),
    );
    let fresh = started(&r.changes);
    assert_eq!(fresh.len(), 1);
    assert_ne!(fresh[0], cmp);
    assert_eq!(c.campaigns().len(), 3);
}

#[test]
fn common_tools_and_shared_vulnerability_alone_do_not_tie_activity() {
    let mut cfg = ClusterConfig::default();
    cfg.campaign.common_tools = vec!["masscan".into()];
    let mut c = engine_with(cfg);
    for (i, s) in ["a", "b", "c"].iter().enumerate() {
        ingest(
            &mut c,
            act(
                s,
                i as u64 * 60,
                activity("CVE-2026-0002", "masscan", Stage::Check),
            ),
        );
    }
    assert_eq!(
        c.campaigns().len(),
        3,
        "a shared vulnerability and a common tool are not the same hands"
    );
    // A tool seen as evidence on many sources stops tying activity together.
    let mut c = engine();
    for i in 0..60 {
        let s = format!("w{i}");
        ingest(
            &mut c,
            obs(&s, i).with(EvidenceKind::ToolIdentity, "busy-tool"),
        );
    }
    ingest(
        &mut c,
        act(
            "w0",
            100,
            activity("CVE-2026-0003", "busy-tool", Stage::Check),
        ),
    );
    ingest(
        &mut c,
        act(
            "w1",
            200,
            activity("CVE-2026-0003", "busy-tool", Stage::Check),
        ),
    );
    assert_eq!(c.campaigns().len(), 2);
}

#[test]
fn shared_payload_ties_activity_and_actor_roles_follow_clusters() {
    let mut c = engine();
    let family = Activity {
        payload_families: vec!["MiraiLike".into()],
        stage: Some(Stage::PayloadDelivery),
        ..Activity::default()
    };
    let r = ingest(
        &mut c,
        obs("p1", 0)
            .with(EvidenceKind::PayloadHash, "sha256:aa")
            .with_activity(family.clone()),
    );
    let ids = started(&r.changes);
    assert_eq!(ids.len(), 1);
    // A second source drops the same private payload: same actor, same campaign.
    let r = ingest(
        &mut c,
        obs("p2", 600)
            .with(EvidenceKind::PayloadHash, "sha256:aa")
            .with_activity(family.clone()),
    );
    assert!(started(&r.changes).is_empty());
    assert!(same(&c, "p1", "p2"));
    let v = c.campaign(&ids[0]).unwrap();
    assert_eq!(v.actors.len(), 1, "both sources belong to one actor");
    assert_eq!(v.actors[0].sources.len(), 2);
    assert_eq!(v.actors[0].role, CampaignRole::Exploiter);
    assert!(v.themes.contains(&Theme::PayloadFamily("mirailike".into())));
    assert!(v.themes.iter().any(|t| matches!(t, Theme::Artifact(_))));
    // Activity with no theme does not create campaigns.
    let r = ingest(&mut c, obs("p3", 900).with_activity(Activity::default()));
    assert!(started(&r.changes).is_empty());
    assert_eq!(c.campaigns().len(), 1);
}

#[test]
fn campaigns_are_capped() {
    let mut cfg = ClusterConfig::default();
    cfg.campaign.max_campaigns = 5;
    cfg.campaign.max_participants = 3;
    let mut c = engine_with(cfg);
    for i in 0..20u64 {
        ingest(
            &mut c,
            act(
                &format!("x{i}"),
                i,
                activity(&format!("CVE-2026-{i:04}"), "t", Stage::Check),
            ),
        );
    }
    assert_eq!(c.campaigns().len(), 5);
    // The newest survive.
    assert!(c.campaigns().iter().all(|v| v.start >= at(15)));
    let mut c = engine_with({
        let mut cfg = ClusterConfig::default();
        cfg.campaign.max_participants = 3;
        cfg
    });
    for i in 0..10u64 {
        ingest(
            &mut c,
            act(
                &format!("y{i}"),
                i,
                activity("CVE-2026-9999", "rare-kit", Stage::Check),
            ),
        );
    }
    let all = c.campaigns();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].actors.len(), 3);
    assert_eq!(all[0].participants_dropped, 7);
}
