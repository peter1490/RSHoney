//! Every naming pattern of the naming pack renders names that match it, and generated worlds
//! use every convention consistently.

mod common;

use rsh_world::model::HostRole;
use rsh_world::naming::{Case, MatchContext, NamePattern, NameValues};

fn ctx() -> MatchContext {
    MatchContext {
        sites: vec!["PAR".into(), "LYS".into(), "par".into(), "lys".into()],
        roles: common::packs()
            .roles
            .iter()
            .map(|r| r.code.clone())
            .collect(),
        departments: vec!["FIN".into(), "IT".into(), "ALL".into()],
    }
}

fn samples() -> Vec<NameValues<'static>> {
    let mut v = Vec::new();
    for (given, surname) in [
        ("Jean-Luc", "O'Brien"),
        ("Éloïse", "de la Fontaine-Bérard"),
        ("Zoë", "Ng"),
        ("Maximilian", "Vanderbergenshausen"),
    ] {
        for disambiguator in [0, 2, 17] {
            v.push(NameValues {
                site: Some("par"),
                role: Some("db"),
                department: Some("FIN"),
                seq: Some(7),
                given: Some(given),
                surname: Some(surname),
                word: Some("backup"),
                disambiguator,
            });
        }
    }
    v
}

#[test]
fn every_pack_pattern_renders_names_that_match_it() {
    let packs = common::packs();
    let ctx = ctx();
    let mut checked = 0;
    for conv in &packs.naming.conventions {
        for (field, pattern) in conv.patterns() {
            for values in samples() {
                let mut values = values;
                // Site codes are rendered in the pattern's case.
                let site = match pattern.case() {
                    Case::Upper => "PAR",
                    _ => "par",
                };
                values.site = Some(site);
                let name = pattern
                    .render(&values)
                    .unwrap_or_else(|e| panic!("{} {field}: {e}", conv.id));
                assert!(
                    name.len() <= pattern.max_len(),
                    "{name} too long for {}",
                    pattern.source()
                );
                assert!(name.is_ascii(), "{name}");
                assert!(
                    pattern.matches(&name, &ctx),
                    "{} {field}: `{name}` does not match `{}`",
                    conv.id,
                    pattern.source()
                );
                checked += 1;
            }
        }
    }
    assert!(checked > 100);
}

#[test]
fn patterns_reject_foreign_names() {
    let p = NamePattern::parse("{site}-{role}{seq:2}", Case::Lower, 15)
        .unwrap_or_else(|e| panic!("{e}"));
    let ctx = ctx();
    assert!(p.matches("par-db07", &ctx));
    assert!(!p.matches("par-db7", &ctx));
    assert!(!p.matches("xyz-db07", &ctx));
    assert!(!p.matches("par-zz07", &ctx));
    assert!(!p.matches("PAR-DB07", &ctx));
    assert!(!p.matches("par-db07-extra", &ctx));
}

#[test]
fn generated_worlds_follow_each_convention() {
    let packs = common::packs();
    let catalog = common::catalog();
    let mut seen = std::collections::BTreeSet::new();
    for seed in 0..40u64 {
        let spec = common::spec("naming", "finance", "us", 30);
        let w =
            rsh_world::generate(seed, &spec, &packs, &catalog).unwrap_or_else(|e| panic!("{e}"));
        if !seen.insert(w.naming.id.clone()) {
            continue;
        }
        let f = rsh_world::check(&w, &rsh_world::CheckOptions::from_packs(&packs));
        let naming: Vec<_> = f
            .iter()
            .filter(|x| x.rule == rsh_world::Rule::NamingConvention)
            .collect();
        assert!(naming.is_empty(), "{}: {naming:#?}", w.naming.id);
        assert!(w.hosts.iter().any(|h| h.role == HostRole::Workstation));
        if seen.len() == packs.naming.conventions.len() {
            break;
        }
    }
    assert_eq!(
        seen.len(),
        packs.naming.conventions.len(),
        "not every convention was exercised"
    );
}

#[test]
fn operator_convention_is_used() {
    let packs = common::packs();
    let mut spec = common::spec("naming", "retail", "gb", 40);
    let mut conv = packs.naming.conventions[0].clone();
    conv.id = "operator".into();
    conv.server = NamePattern::parse("srv{site}{seq:3}{role}", Case::Lower, 15)
        .unwrap_or_else(|e| panic!("{e}"));
    spec.naming = Some(conv);
    let w =
        rsh_world::generate(3, &spec, &packs, &common::catalog()).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(w.naming.id, "operator");
    let dc = w
        .hosts
        .iter()
        .find(|h| h.role == HostRole::DomainController)
        .unwrap_or_else(|| panic!("dc"));
    assert!(dc.hostname.starts_with("srv"), "{}", dc.hostname);
    let f = rsh_world::check(&w, &rsh_world::CheckOptions::from_packs(&packs));
    assert!(!rsh_world::has_errors(&f), "{f:#?}");
}
