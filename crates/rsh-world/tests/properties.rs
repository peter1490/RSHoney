//! Property tests: generated worlds never fail their own checker at error level and respect
//! the time-line invariants; every parser accepts arbitrary input without panicking.

mod common;

use proptest::prelude::*;
use rsh_core::Timestamp;
use rsh_world::check::{CheckOptions, Rule, Severity, check};
use rsh_world::model::{FlowSource, HostRole, MailParty, World, WorldIndex};
use rsh_world::spec::{ProductSpec, WorldSpec};

fn spec_strategy() -> impl Strategy<Value = (u64, WorldSpec)> {
    (
        any::<u64>(),
        prop::sample::select(vec!["retail", "manufacturing", "finance", "logistics"]),
        prop::sample::select(vec!["fr", "gb", "us"]),
        prop::option::of(prop::sample::select(vec!["en", "fr"])),
        5u32..360,
        prop::option::of(1u32..5),
        any::<[bool; 4]>(),
        0i64..(4 * 365),
    )
        .prop_map(
            |(seed, sector, country, language, people, sites, flags, back)| {
                let mut s = common::spec("prop", sector, country, people);
                s.language = language.map(str::to_owned);
                s.sites = sites;
                let reference = common::reference().unix_seconds() - back * 86_400;
                s.reference_time =
                    Timestamp::from_unix_seconds(reference).unwrap_or(common::reference());
                s.content.workstations = flags[0];
                s.content.directory = flags[1];
                if flags[2] {
                    s.products.push(ProductSpec {
                        product: "corvid-server".into(),
                        role: HostRole::AppServer,
                        count: 2,
                        exposed: true,
                        site: None,
                    });
                }
                if flags[3] {
                    s.public_ranges.clear();
                    s.products.retain(|p| !p.exposed);
                }
                (seed, s)
            },
        )
}

/// Explicit time-line invariants (the checker covers them too; these do not depend on it).
fn timeline_invariants(w: &World) {
    let now = w.meta.reference_time;
    for h in &w.hosts {
        assert!(
            h.installed <= h.last_boot && h.last_boot <= now,
            "{}",
            h.hostname
        );
        if let Some(p) = &h.patch {
            assert!(
                h.installed <= p.installed && p.installed <= now,
                "{}",
                h.hostname
            );
            assert!(p.released.midnight_utc() <= p.installed.unix_seconds());
        }
        assert!(h.os.released.midnight_utc() <= h.installed.unix_seconds());
    }
    for c in &w.certificates {
        assert!(
            c.not_before < c.not_after && c.not_before <= now,
            "{}",
            c.id
        );
    }
    for p in &w.people {
        assert!(p.account_created <= p.password_last_set && p.password_last_set <= now);
        if let Some(l) = p.left {
            assert!(p.hired < l && l <= now);
        }
    }
    for m in &w.content.messages {
        assert!(m.sent <= now);
    }
    // Logs end shortly before the reference time.
    for s in &w.content.log_segments {
        assert!(s.end <= now && s.start <= s.end);
    }
    let last = w.content.log_segments.iter().map(|s| s.end).max();
    if let Some(last) = last {
        assert!(
            now.unix_seconds() - last.unix_seconds() <= 3_600,
            "logs end {last}, now {now}"
        );
    }
}

/// Every reference made by content resolves to an entity of the same world.
fn references_resolve(w: &World) {
    let ix = WorldIndex::new(w);
    for m in &w.content.messages {
        for p in std::iter::once(&m.from).chain(&m.to).chain(&m.cc) {
            if let MailParty::Person(id) = p {
                assert!(ix.person(id).is_some(), "{id}");
            }
        }
        for d in &m.deliveries {
            assert!(ix.mailboxes.contains_key(d.mailbox.as_str()));
        }
    }
    for t in &w.content.file_trees {
        assert!(ix.host(&t.host).is_some());
        for e in &t.entries {
            if let Some(o) = &e.owner {
                assert!(ix.person(o).is_some());
            }
        }
    }
    for f in &w.flows {
        assert!(ix.host(&f.to).is_some());
        if let FlowSource::Host(h) = &f.from {
            assert!(ix.host(h).is_some());
        }
    }
    for d in &w.content.device_configs {
        assert!(ix.host(&d.host).is_some());
        for t in &d.tunnels {
            assert!(ix.host(&t.peer).is_some());
            assert!(ix.slots.contains_key(t.psk_slot.as_str()));
        }
    }
    for e in &w.content.directory {
        if let Some(id) = &e.entity {
            let known = ix.people.contains_key(id.as_str())
                || ix.groups.contains_key(id.as_str())
                || ix.hosts.contains_key(id.as_str())
                || ix.service_accounts.contains_key(id.as_str());
            assert!(known, "{id}");
        }
    }
    for c in &w.content.cms_sites {
        for u in &c.users {
            if let Some(p) = &u.person {
                assert!(ix.person(p).is_some());
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        // `RSH_WORLD_CASES=500 cargo test --test properties` for a longer run.
        cases: std::env::var("RSH_WORLD_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(20),
        max_shrink_iters: 8,
        .. ProptestConfig::default()
    })]

    #[test]
    fn generated_worlds_pass_their_checker((seed, spec) in spec_strategy()) {
        let packs = common::packs();
        let w = rsh_world::generate(seed, &spec, &packs, &common::catalog());
        let w = match w {
            Ok(w) => w,
            Err(e) => panic!("generation failed for seed {seed}: {e}"),
        };
        let findings = check(&w, &CheckOptions::from_packs(&packs));
        let errors: Vec<_> = findings.iter().filter(|f| f.severity == Severity::Error).collect();
        prop_assert!(errors.is_empty(), "seed {}: {:#?}", seed, errors);
        prop_assert!(!findings.iter().any(|f| f.rule == Rule::DanglingReference));
        timeline_invariants(&w);
        references_resolve(&w);
    }
}

fn arbitrary_text() -> impl Strategy<Value = String> {
    prop_oneof![
        any::<String>(),
        "[a-z_{}:\\[\\]|\\\\. -]{0,80}",
        prop::collection::vec(any::<u8>(), 0..300)
            .prop_map(|b| String::from_utf8_lossy(&b).into_owned()),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, .. ProptestConfig::default() })]

    #[test]
    fn parsers_never_panic(text in arbitrary_text(), bytes in prop::collection::vec(any::<u8>(), 0..400)) {
        let _ = rsh_world::spec::WorldSpec::from_yaml_str(&text);
        let _ = rsh_world::catalog::Catalog::from_yaml_str(&text);
        let _ = rsh_world::check::DenyLists::from_yaml_str(&text);
        let _ = rsh_world::freeze::FrozenWorld::load(&bytes, 1 << 20);
        let _ = rsh_world::freeze::FrozenWorld::load(text.as_bytes(), 1 << 20);
        let _ = text.parse::<rsh_world::net::Ipv4Net>();
        let _ = rsh_world::net::Mac::parse_oui(&text);
        let _ = rsh_world::calendar::Date::parse(&text);
        if let Ok(t) = rsh_world::text::Template::parse(&text) {
            let mut rng = rsh_world::rng::Seed(1).stream("fuzz");
            let _ = t.render(&rsh_world::text::Slots::new(), &mut rng);
        }
        for case in [rsh_world::naming::Case::Lower, rsh_world::naming::Case::Upper, rsh_world::naming::Case::Title] {
            if let Ok(p) = rsh_world::naming::NamePattern::parse(&text, case, 64) {
                let _ = p.matches(&text, &rsh_world::naming::MatchContext::default());
                let _ = p.render(&rsh_world::naming::NameValues::default());
            }
        }
        let _ = rsh_world::text::normalise_for_match(&text);
        let _ = rsh_world::text::slug(&text);
    }

    #[test]
    fn pack_replacement_never_panics(text in arbitrary_text()) {
        use rsh_world::packs::PackKind;
        let mut packs = common::packs();
        let before = packs.clone();
        for kind in [PackKind::Country, PackKind::Sectors, PackKind::Language, PackKind::Roles,
                     PackKind::Naming, PackKind::FileTypes, PackKind::Placeholders, PackKind::Reserved] {
            if packs.replace(kind, &text).is_err() {
                // A rejected replacement leaves the packs untouched.
                prop_assert_eq!(&packs, &before);
            }
        }
    }

    #[test]
    fn checker_survives_hostile_text(text in arbitrary_text()) {
        static BASE: std::sync::OnceLock<World> = std::sync::OnceLock::new();
        let base = BASE.get_or_init(|| {
            rsh_world::generate(4, &common::spec("fuzz", "retail", "gb", 20), &common::packs(), &common::catalog())
                .unwrap_or_else(|e| panic!("{e}"))
        });
        let mut w = base.clone();
        if let Some(m) = w.content.messages.first_mut() {
            m.body = text.clone();
            m.subject = text.clone();
        }
        if let Some(p) = w.people.first_mut() {
            p.display_name = text.clone();
            p.email = text.clone();
        }
        w.organisation.name = text.clone();
        let _ = check(&w, &CheckOptions::from_packs(&common::packs()));
        let mut minter = rsh_world::DeterministicMinter::new(b"fuzz");
        let _ = rsh_world::fill_tokens(&mut w, &mut minter);
        if let Some(h) = w.hosts.first() {
            let _ = rsh_world::derive_persona(&w, &h.id);
        }
    }
}
