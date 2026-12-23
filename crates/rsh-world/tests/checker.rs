//! The checker catches each finding type on deliberate corruption: one mutation per rule.

mod common;

use std::net::Ipv4Addr;
use std::sync::OnceLock;

use rsh_core::Timestamp;
use rsh_world::check::{CheckOptions, Finding, Rule, Severity, check, has_errors};
use rsh_world::model::{
    DeptId, HostRole, ImportedKind, Issuer, MailParty, PersonId, SlotId, World, Zone,
};
use rsh_world::{DeterministicMinter, fill_tokens};

fn generated() -> &'static World {
    static W: OnceLock<World> = OnceLock::new();
    W.get_or_init(|| {
        let spec = common::spec("checker", "retail", "fr", 140);
        rsh_world::generate(31, &spec, &common::packs(), &common::catalog())
            .unwrap_or_else(|e| panic!("generate: {e}"))
    })
}

/// The generated world with every token slot filled.
fn base() -> World {
    let mut w = generated().clone();
    fill_tokens(&mut w, &mut DeterministicMinter::new(b"checker"))
        .unwrap_or_else(|e| panic!("fill: {e}"));
    w
}

fn options() -> CheckOptions {
    CheckOptions::from_packs(&common::packs())
}

fn run(w: &World) -> Vec<Finding> {
    check(w, &options())
}

#[track_caller]
fn expect(findings: &[Finding], rule: Rule, severity: Severity, path_part: &str) {
    assert!(
        findings
            .iter()
            .any(|f| f.rule == rule && f.severity == severity && f.path.contains(path_part)),
        "expected {rule:?}/{severity:?} at `{path_part}`, got {:#?}",
        findings
            .iter()
            .filter(|f| f.rule == rule)
            .collect::<Vec<_>>()
    );
}

fn ts(s: i64) -> Timestamp {
    Timestamp::from_unix_seconds(s).unwrap_or(Timestamp::UNIX_EPOCH)
}

fn index_of_role(w: &World, role: HostRole) -> usize {
    w.hosts
        .iter()
        .position(|h| h.role == role)
        .unwrap_or_else(|| panic!("no {role}"))
}

#[test]
fn generated_world_has_no_errors() {
    let findings = run(&base());
    assert!(
        !has_errors(&findings),
        "{:#?}",
        findings
            .iter()
            .filter(|f| f.severity == Severity::Error)
            .collect::<Vec<_>>()
    );
}

#[test]
fn format_version() {
    let mut w = base();
    w.meta.format = 99;
    expect(
        &run(&w),
        Rule::FormatVersion,
        Severity::Error,
        "meta.format",
    );
}

#[test]
fn duplicate_id() {
    let mut w = base();
    let id = w.people[0].id.clone();
    w.people[1].id = id.clone();
    expect(&run(&w), Rule::DuplicateId, Severity::Error, id.as_str());
}

#[test]
fn dangling_reference() {
    let mut w = base();
    w.people[0].department = DeptId("dept-99999".into());
    expect(
        &run(&w),
        Rule::DanglingReference,
        Severity::Error,
        "department",
    );
}

#[test]
fn date_order() {
    let mut w = base();
    let installed = w.hosts[0].installed.unix_seconds();
    w.hosts[0].last_boot = ts(installed - 86_400);
    expect(&run(&w), Rule::DateOrder, Severity::Error, "last_boot");
}

#[test]
fn file_predates_its_owner() {
    let mut w = base();
    let (ti, ei) = w
        .content
        .file_trees
        .iter()
        .enumerate()
        .find_map(|(ti, t)| {
            t.entries
                .iter()
                .position(|e| e.owner.is_some())
                .map(|ei| (ti, ei))
        })
        .unwrap_or_else(|| panic!("no owned file"));
    let owner = w.content.file_trees[ti].entries[ei]
        .owner
        .clone()
        .unwrap_or_else(|| panic!("owner"));
    let created = w
        .people
        .iter()
        .find(|p| p.id == owner)
        .map(|p| p.account_created.unix_seconds())
        .unwrap_or(0);
    w.content.file_trees[ti].entries[ei].created = ts(created - 86_400);
    expect(&run(&w), Rule::DateOrder, Severity::Error, "entries[");
}

#[test]
fn future_date() {
    let mut w = base();
    w.content.messages[0].sent = ts(w.meta.reference_time.unix_seconds() + 86_400);
    expect(&run(&w), Rule::FutureDate, Severity::Error, "messages[");
}

#[test]
fn before_founding() {
    let mut w = base();
    let founded = rsh_world::calendar::Date::new(w.organisation.founded, 1, 1)
        .map_or(0, rsh_world::calendar::Date::midnight_utc);
    w.groups[0].created = ts(founded - 400 * 86_400);
    expect(&run(&w), Rule::BeforeFounding, Severity::Error, "groups[");
}

#[test]
fn naming_convention() {
    let mut w = base();
    let i = index_of_role(&w, HostRole::FileServer);
    w.hosts[i].hostname = "Not_A_Name".into();
    expect(
        &run(&w),
        Rule::NamingConvention,
        Severity::Error,
        "hostname",
    );
}

#[test]
fn duplicate_name() {
    let mut w = base();
    let name = w.hosts[0].hostname.clone();
    w.hosts[1].hostname = name;
    expect(&run(&w), Rule::DuplicateName, Severity::Error, "hostname");
}

#[test]
fn fqdn_mismatch() {
    let mut w = base();
    w.hosts[0].fqdn = "elsewhere.example".into();
    expect(&run(&w), Rule::FqdnMismatch, Severity::Error, "fqdn");
}

#[test]
fn mail_domain() {
    let mut w = base();
    w.people[0].email = "someone@other-company.example".into();
    expect(&run(&w), Rule::MailDomain, Severity::Error, "email");
}

#[test]
fn address_outside_plan() {
    let mut w = base();
    let i = index_of_role(&w, HostRole::DomainController);
    w.hosts[i].addresses[0].ip = Ipv4Addr::new(192, 0, 2, 77);
    expect(
        &run(&w),
        Rule::AddressOutsidePlan,
        Severity::Error,
        "addresses[0]",
    );
}

#[test]
fn address_overlap() {
    let mut w = base();
    let net = w.address_plan.subnets[0].network;
    w.address_plan.subnets[1].network = net;
    expect(&run(&w), Rule::AddressOverlap, Severity::Error, "subnets[");
}

#[test]
fn duplicate_address() {
    let mut w = base();
    let ip = w.hosts[0].addresses[0].ip;
    let subnet = w.hosts[0].addresses[0].subnet.clone();
    let j = w
        .hosts
        .iter()
        .position(|h| {
            h.addresses.first().is_some_and(|a| a.subnet == subnet) && h.id != w.hosts[0].id
        })
        .unwrap_or_else(|| panic!("no neighbour"));
    w.hosts[j].addresses[0].ip = ip;
    expect(
        &run(&w),
        Rule::DuplicateAddress,
        Severity::Error,
        "addresses[0]",
    );
}

#[test]
fn gateway_assigned() {
    let mut w = base();
    let i = index_of_role(&w, HostRole::DomainController);
    let subnet = w.hosts[i].addresses[0].subnet.clone();
    let gw = w
        .address_plan
        .subnets
        .iter()
        .find(|s| s.id == subnet)
        .map(|s| s.gateway)
        .unwrap_or_else(|| panic!("subnet"));
    w.hosts[i].addresses[0].ip = gw;
    expect(
        &run(&w),
        Rule::GatewayAssigned,
        Severity::Error,
        "addresses[0]",
    );
}

#[test]
fn reserved_range() {
    let mut w = base();
    w.address_plan.public_ranges[0] = "10.1.0.0/24".parse().unwrap_or_else(|_| panic!("net"));
    expect(
        &run(&w),
        Rule::ReservedRange,
        Severity::Error,
        "public_ranges[0]",
    );
}

#[test]
fn documentation_range_is_a_warning() {
    // The test specification uses 198.51.100.0/24 (TEST-NET-2).
    expect(
        &run(&base()),
        Rule::DocumentationRange,
        Severity::Warning,
        "public_ranges[0]",
    );
}

#[test]
fn private_supernet() {
    let mut w = base();
    w.address_plan.private_supernet = "8.0.0.0/16".parse().unwrap_or_else(|_| panic!("net"));
    expect(
        &run(&w),
        Rule::PrivateSupernet,
        Severity::Error,
        "private_supernet",
    );
}

#[test]
fn certificate_chain() {
    let mut w = base();
    let leaf = w
        .certificates
        .iter()
        .position(|c| !c.is_ca && matches!(c.issuer, Issuer::InternalCa { .. }))
        .unwrap_or_else(|| panic!("no CA-issued certificate"));
    let other = w
        .certificates
        .iter()
        .find(|c| !c.is_ca && c.id != w.certificates[leaf].id)
        .map(|c| c.id.clone())
        .unwrap_or_else(|| panic!("no other certificate"));
    w.certificates[leaf].issuer = Issuer::InternalCa { ca: other };
    expect(&run(&w), Rule::CertificateChain, Severity::Error, "issuer");
}

#[test]
fn certificate_name() {
    let mut w = base();
    let i = w
        .certificates
        .iter()
        .position(|c| !c.is_ca)
        .unwrap_or_else(|| panic!("no certificate"));
    w.certificates[i].subject_cn = "unrelated.example".into();
    w.certificates[i].subject_alt_names.clear();
    expect(
        &run(&w),
        Rule::CertificateName,
        Severity::Warning,
        "subject_cn",
    );
}

#[test]
fn implausible_distribution() {
    let mut w = base();
    let t = w.people[0].hired;
    for p in &mut w.people {
        p.hired = t;
    }
    expect(
        &run(&w),
        Rule::ImplausibleDistribution,
        Severity::Warning,
        "people.hired",
    );
}

#[test]
fn placeholder() {
    let mut w = base();
    w.content.messages[0]
        .body
        .push_str("\nLorem ipsum dolor sit amet.");
    expect(&run(&w), Rule::Placeholder, Severity::Error, "messages[");
    let mut w = base();
    w.content.messages[0].body.push_str(" {missing.slot} ${x}");
    expect(&run(&w), Rule::Placeholder, Severity::Error, "body");
}

/// The reserved suffix ending a domain name is part of the name, not a word: it forms no
/// placeholder phrase with the next word. Everything else still does.
#[test]
fn placeholder_phrases_and_reserved_suffixes() {
    let placeholders_in = |body: &str| {
        let mut w = base();
        w.content.messages[0].body = body.to_owned();
        let at = format!("messages[{}]", w.content.messages[0].id);
        run(&w)
            .into_iter()
            .filter(|f| f.rule == Rule::Placeholder && f.path.contains(&at))
            .map(|f| f.message)
            .collect::<Vec<_>>()
    };
    // A home-directory SSH configuration naming a host of a world without operator domains.
    for clean in [
        "Host db01\n    HostName db01.corp.example\n    User alice\n",
        "HostName shop01.decoy-shop.test\nUser bob",
        "Reach DB01.CORP.EXAMPLE. User accounts are reviewed monthly.",
        "mail bob@example.com user list",
    ] {
        assert_eq!(placeholders_in(clean), Vec::<String>::new(), "{clean:?}");
    }
    for (dirty, phrase) in [
        ("Log on as example user first.", "example user"),
        ("for example user accounts", "example user"),
        ("Write to john.doe@corp.example today.", "john doe"),
        ("HostName db01.test.user.example", "test user"),
        ("ssh test.user@db01.corp.example", "test user"),
        ("Lorem ipsum at www.corp.example", "lorem"),
    ] {
        let found = placeholders_in(dirty);
        assert!(
            found.iter().any(|m| m.contains(phrase)),
            "{dirty:?}: {found:?}"
        );
    }
}

#[test]
fn deny_listed() {
    let w = base();
    let mut o = options();
    o.deny.organisations = vec![w.organisation.name.clone()];
    let f = check(&w, &o);
    expect(&f, Rule::DenyListed, Severity::Error, "organisation.name");

    let mut o = options();
    o.deny.people = vec![w.people[3].display_name.clone()];
    expect(
        &check(&w, &o),
        Rule::DenyListed,
        Severity::Error,
        "display_name",
    );

    let mut o = options();
    o.deny.domains = vec![w.domains.public.clone()];
    expect(
        &check(&w, &o),
        Rule::DenyListed,
        Severity::Error,
        "domains.public",
    );

    let mut o = options();
    o.deny.address_ranges = vec!["198.51.100.0/25".parse().unwrap_or_else(|_| panic!("net"))];
    expect(
        &check(&w, &o),
        Rule::DenyListed,
        Severity::Error,
        "public_ranges[0]",
    );
}

#[test]
fn non_fictional_domain() {
    let mut w = base();
    w.partners[0].domain = "some-real-company.com".into();
    expect(
        &run(&w),
        Rule::NonFictionalDomain,
        Severity::Error,
        "partners[",
    );
}

#[test]
fn token_unfilled() {
    let w = generated().clone();
    expect(
        &run(&w),
        Rule::TokenUnfilled,
        Severity::Warning,
        "tokens.slots[",
    );
    let mut o = options();
    o.require_tokens_filled = true;
    expect(
        &check(&w, &o),
        Rule::TokenUnfilled,
        Severity::Error,
        "tokens.slots[",
    );
}

#[test]
fn token_marker_dangling() {
    let mut w = base();
    w.content.messages[0].body.push_str(" {{token:slot-99999}}");
    expect(
        &run(&w),
        Rule::TokenMarkerDangling,
        Severity::Error,
        "messages[",
    );
}

#[test]
fn token_placement_orphan() {
    let mut w = base();
    w.tokens.placements[0].slot = SlotId("slot-99999".into());
    expect(
        &run(&w),
        Rule::TokenPlacementOrphan,
        Severity::Error,
        "slot-99999",
    );
}

fn with_imported() -> (World, rsh_world::model::ImportedId) {
    let mut w = base();
    let item = rsh_world::imported::pending(
        ImportedKind::MailBody,
        "fr",
        None,
        "Bonjour,\n\nLe rapport est en pièce jointe.\n".into(),
        rsh_world::model::ContentOrigin {
            producer: "build-time writer".into(),
            model: None,
            prompt_ref: None,
            produced_at: w.meta.reference_time,
        },
    );
    let id = rsh_world::imported::attach(&mut w, item).unwrap_or_else(|e| panic!("attach: {e}"));
    (w, id)
}

#[test]
fn imported_unreviewed() {
    let (mut w, id) = with_imported();
    if let Some(i) = w.imported.iter_mut().find(|i| i.id == id) {
        i.applied_to = Some(rsh_world::model::SlotLocation {
            collection: "messages".into(),
            entity: "msg-00001".into(),
            field: "body".into(),
        });
    }
    expect(
        &run(&w),
        Rule::ImportedUnreviewed,
        Severity::Error,
        "imported[",
    );
}

#[test]
fn imported_hash_mismatch() {
    let (mut w, _) = with_imported();
    if let Some(i) = w.imported.first_mut() {
        i.text.push_str("tampered");
    }
    expect(
        &run(&w),
        Rule::ImportedHashMismatch,
        Severity::Error,
        "sha256",
    );
}

#[test]
fn manager_cycle() {
    let mut w = base();
    let (a, b) = (w.people[0].id.clone(), w.people[1].id.clone());
    w.people[0].manager = Some(b);
    w.people[1].manager = Some(a);
    expect(&run(&w), Rule::ManagerCycle, Severity::Error, "manager");
}

#[test]
fn disabled_activity() {
    let mut w = base();
    let i = w
        .content
        .messages
        .iter()
        .position(|m| matches!(m.from, MailParty::Person(_)))
        .unwrap_or_else(|| panic!("no internal message"));
    let MailParty::Person(sender) = w.content.messages[i].from.clone() else {
        panic!("not a person");
    };
    let sent = w.content.messages[i].sent.unix_seconds();
    let p = w
        .people
        .iter_mut()
        .find(|p| p.id == sender)
        .unwrap_or_else(|| panic!("sender"));
    p.left = Some(ts(sent - 3_600));
    p.disabled = true;
    expect(&run(&w), Rule::DisabledActivity, Severity::Error, "sent");
}

#[test]
fn limit_exceeded() {
    let mut w = base();
    w.meta.spec.limits.max_people = 3;
    expect(&run(&w), Rule::LimitExceeded, Severity::Error, "people");
}

#[test]
fn subnet_zone_public_outside_ranges() {
    let mut w = base();
    let i = w
        .address_plan
        .subnets
        .iter()
        .position(|s| s.zone == Zone::Public)
        .unwrap_or_else(|| panic!("no public subnet"));
    w.address_plan.subnets[i].network = "203.0.113.0/28".parse().unwrap_or_else(|_| panic!("net"));
    expect(
        &run(&w),
        Rule::AddressOutsidePlan,
        Severity::Error,
        "network",
    );
}

#[test]
fn findings_are_bounded() {
    let mut w = base();
    for m in &mut w.content.messages {
        m.body.push_str(" lorem");
    }
    let mut o = options();
    o.max_findings = 5;
    assert_eq!(check(&w, &o).len(), 5);
}

#[test]
fn person_ids_are_checked_in_threads() {
    let mut w = base();
    w.content.threads[0]
        .participants
        .push(PersonId("per-99999".into()));
    expect(
        &run(&w),
        Rule::DanglingReference,
        Severity::Error,
        "participants",
    );
}

/// A password may hold anything, template syntax included.
#[test]
fn template_syntax_inside_a_planted_secret_is_not_residue() {
    let mut w = base();
    let Some(secret) = w.tokens.placements.first().map(|p| p.value.clone()) else {
        panic!("no placement")
    };
    w.tokens.placements[0].value = format!("{secret}%s${{x");
    let planted = w.tokens.placements[0].value.clone();
    w.content.messages[0].body = format!("the password is {planted}\n");
    let residue = |w: &World| {
        run(w)
            .into_iter()
            .filter(|f| f.rule == Rule::Placeholder && f.path.contains("messages"))
            .count()
    };
    assert_eq!(residue(&w), 0);
    w.content.messages[0].body.push_str("Dear %s,\n");
    assert_eq!(residue(&w), 1);
}
