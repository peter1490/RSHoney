//! Deny lists and reserved names: worlds point at nothing real.

mod common;

use rsh_world::check::{CheckOptions, DenyLists, Rule, Severity, check, within_reserved};
use rsh_world::model::MailParty;

#[test]
fn without_operator_domains_everything_is_under_example_names() {
    let packs = common::packs();
    let spec = common::spec("fiction", "finance", "fr", 120);
    let w =
        rsh_world::generate(8, &spec, &packs, &common::catalog()).unwrap_or_else(|e| panic!("{e}"));
    let reserved = &packs.reserved.example_suffixes;
    assert!(
        within_reserved(&w.domains.public, reserved),
        "{}",
        w.domains.public
    );
    assert!(
        within_reserved(&w.domains.internal, reserved),
        "{}",
        w.domains.internal
    );
    for p in &w.partners {
        assert!(within_reserved(&p.domain, reserved), "{}", p.domain);
    }
    for m in &w.content.messages {
        for party in std::iter::once(&m.from).chain(&m.to) {
            if let MailParty::External { address, .. } = party
                && !address.starts_with("{{token:")
            {
                let domain = address.rsplit_once('@').map_or("", |(_, d)| d);
                assert!(within_reserved(domain, reserved), "{address}");
            }
        }
    }
    let f = check(&w, &CheckOptions::from_packs(&packs));
    assert!(
        !f.iter().any(|x| x.rule == Rule::NonFictionalDomain),
        "{f:#?}"
    );
}

#[test]
fn operator_domains_are_used_and_accepted() {
    let packs = common::packs();
    let mut spec = common::spec("fiction", "retail", "gb", 60);
    spec.domains = vec!["decoy-shop.test".into()];
    spec.external_domains = vec!["supplier-one.test".into(), "supplier-two.test".into()];
    spec.organisation_name = Some("Harrowgate Provisions Ltd".into());
    let w =
        rsh_world::generate(8, &spec, &packs, &common::catalog()).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(w.domains.public, "decoy-shop.test");
    assert!(w.domains.operator_supplied);
    assert_eq!(w.organisation.name, "Harrowgate Provisions Ltd");
    assert!(w.partners.iter().any(|p| p.domain == "supplier-one.test"));
    let f = check(&w, &CheckOptions::from_packs(&packs));
    assert!(!rsh_world::has_errors(&f), "{f:#?}");
}

#[test]
fn invented_domains_under_real_suffixes_are_errors() {
    let packs = common::packs();
    let spec = common::spec("fiction", "retail", "gb", 40);
    let mut w =
        rsh_world::generate(8, &spec, &packs, &common::catalog()).unwrap_or_else(|e| panic!("{e}"));
    w.domains.subdomains[0].name = format!("www.{}", "plausible-company.co.uk");
    let f = check(&w, &CheckOptions::from_packs(&packs));
    assert!(
        f.iter()
            .any(|x| x.rule == Rule::NonFictionalDomain && x.severity == Severity::Error)
    );
}

#[test]
fn invalid_operator_domains_are_rejected_by_the_spec() {
    let mut spec = common::spec("fiction", "retail", "gb", 40);
    spec.domains = vec!["not a domain".into()];
    assert!(spec.validate().is_err());
    let mut spec = common::spec("fiction", "retail", "gb", 40);
    spec.private_supernet = Some("8.8.0.0/16".parse().unwrap_or_else(|_| panic!("net")));
    assert!(spec.validate().is_err());
    let mut spec = common::spec("fiction", "retail", "gb", 40);
    spec.private_supernet = Some("172.32.0.0/16".parse().unwrap_or_else(|_| panic!("net")));
    assert!(spec.validate().is_err(), "172.32/16 is outside 172.16/12");
}

#[test]
fn deny_lists_load_from_yaml_and_apply_everywhere() {
    let packs = common::packs();
    let spec = common::spec("fiction", "logistics", "us", 80);
    let w = rsh_world::generate(12, &spec, &packs, &common::catalog())
        .unwrap_or_else(|e| panic!("{e}"));
    let partner = w.partners[0].short_name.clone();
    let someone = w.people[5].display_name.clone();
    let yaml = format!(
        "organisations: [\"{partner}\"]\npeople: [\"{someone}\"]\ndomains: [\"{}\"]\naddress_ranges: [\"198.51.100.0/24\"]\nwords: []\n",
        w.partners[1].domain
    );
    let deny = DenyLists::from_yaml_str(&yaml).unwrap_or_else(|e| panic!("{e}"));
    let mut o = CheckOptions::from_packs(&packs);
    o.deny = deny;
    let f = check(&w, &o);
    let denied: Vec<&str> = f
        .iter()
        .filter(|x| x.rule == Rule::DenyListed)
        .map(|x| x.path.as_str())
        .collect();
    assert!(
        denied.iter().any(|p| p.starts_with("partners[")),
        "{denied:?}"
    );
    assert!(
        denied.iter().any(|p| p.contains("display_name")),
        "{denied:?}"
    );
    assert!(
        denied.iter().any(|p| p.contains("public_ranges")),
        "{denied:?}"
    );
    assert!(DenyLists::from_yaml_str("organisations: 5").is_err());
    assert!(DenyLists::from_yaml_str("unknown_key: []").is_err());
}

#[test]
fn deny_list_matching_is_whole_word_and_accent_insensitive() {
    let packs = common::packs();
    let spec = common::spec("fiction", "retail", "fr", 30);
    let mut w =
        rsh_world::generate(2, &spec, &packs, &common::catalog()).unwrap_or_else(|e| panic!("{e}"));
    w.content.messages[0].body = "Réunion avec la Société Exemplaire demain.".into();
    let mut o = CheckOptions::from_packs(&packs);
    o.deny.organisations = vec!["societe exemplaire".into()];
    assert!(
        check(&w, &o)
            .iter()
            .any(|x| x.rule == Rule::DenyListed && x.path.contains("messages["))
    );
    // A word inside another word does not match.
    o.deny.organisations = vec!["exemp".into()];
    assert!(!check(&w, &o).iter().any(|x| x.rule == Rule::DenyListed));
}

#[test]
fn placeholder_names_are_caught_in_names_too() {
    let packs = common::packs();
    let spec = common::spec("fiction", "retail", "gb", 30);
    let mut w =
        rsh_world::generate(2, &spec, &packs, &common::catalog()).unwrap_or_else(|e| panic!("{e}"));
    w.partners[0].name = "Contoso Ltd".into();
    let f = check(&w, &CheckOptions::from_packs(&packs));
    assert!(
        f.iter()
            .any(|x| x.rule == Rule::Placeholder && x.path.starts_with("partners["))
    );
}
