//! DNS zones, router and switch configurations and IPv6 policies: off by default, consistent
//! with the hosts when on, and only growing at a refresh.

mod common;

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::OnceLock;

use proptest::prelude::*;
use rsh_core::Timestamp;
use rsh_world::check::{CheckOptions, Finding, Rule, Severity, check};
use rsh_world::freeze::canonical_bytes;
use rsh_world::model::{DnsData, DnsRecord, DnsView, DnsZone, Host, HostRole, World, Zone};
use rsh_world::spec::{Ipv6Spec, WorldSpec};
use rsh_world::{derive_persona, generate, refresh};

fn spec(people: u32) -> WorldSpec {
    let mut s = common::spec("zones", "logistics", "gb", people);
    s.ipv6 = Some(Ipv6Spec::default());
    s
}

fn everything(people: u32) -> WorldSpec {
    let mut s = spec(people);
    s.content.dns_zones = true;
    s.content.network_devices = true;
    s.ipv6 = Some(Ipv6Spec {
        device_policies: true,
        ..Ipv6Spec::default()
    });
    s
}

fn make(seed: u64, s: &WorldSpec) -> World {
    generate::generate(seed, s, &common::packs(), &common::catalog())
        .unwrap_or_else(|e| panic!("generate: {e}"))
}

fn with() -> &'static World {
    static W: OnceLock<World> = OnceLock::new();
    W.get_or_init(|| make(5, &everything(420)))
}

fn without() -> &'static World {
    static W: OnceLock<World> = OnceLock::new();
    W.get_or_init(|| make(5, &spec(420)))
}

fn errors(w: &World) -> Vec<Finding> {
    check(w, &CheckOptions::from_packs(&common::packs()))
        .into_iter()
        .filter(|f| f.severity == Severity::Error)
        .collect()
}

fn zone<'w>(w: &'w World, view: DnsView, name: &str) -> &'w DnsZone {
    w.content
        .dns_zones
        .iter()
        .find(|z| z.view == view && z.name == name)
        .unwrap_or_else(|| panic!("no {view:?} zone {name}"))
}

fn records<'z>(z: &'z DnsZone, name: &str) -> Vec<&'z DnsData> {
    z.records
        .iter()
        .filter(|r| r.name == name)
        .map(|r| &r.data)
        .collect()
}

fn inside_hosts(w: &World) -> impl Iterator<Item = &Host> {
    let public: BTreeSet<_> = w
        .address_plan
        .subnets
        .iter()
        .filter(|s| s.zone == Zone::Public)
        .map(|s| s.id.clone())
        .collect();
    w.hosts
        .iter()
        .filter(move |h| h.addresses.iter().any(|a| !public.contains(&a.subnet)))
}

#[test]
fn off_by_default_nothing_changes() {
    let w = without();
    assert!(w.content.dns_zones.is_empty());
    for d in &w.content.device_configs {
        assert!(d.vlans.is_empty() && d.addresses6.is_empty() && d.policies6.is_empty());
        assert!(d.routes6.is_empty());
    }
    let text = String::from_utf8(canonical_bytes(w).unwrap_or_else(|e| panic!("{e}")))
        .unwrap_or_else(|e| panic!("{e}"));
    for key in [
        "dns_zones",
        "network_devices",
        "device_policies",
        "vlans",
        "addresses6",
        "policies6",
    ] {
        assert!(!text.contains(key), "{key} appears in a world without it");
    }
}

#[test]
fn the_switches_change_nothing_else() {
    let (a, mut b) = (without(), with().clone());
    assert_eq!(a.hosts, b.hosts);
    assert_eq!(a.people, b.people);
    assert_eq!(a.content.messages, b.content.messages);
    assert_eq!(a.content.file_trees.len(), b.content.file_trees.len());
    // Firewall and VPN configurations are the same apart from the IPv6 lists.
    let firewalls = a.content.device_configs.len();
    b.content.device_configs.truncate(firewalls);
    for d in &mut b.content.device_configs {
        d.addresses6.clear();
        d.address_groups6.clear();
        d.policies6.clear();
        d.routes6.clear();
    }
    assert_eq!(a.content.device_configs, b.content.device_configs);
}

#[test]
fn a_world_with_everything_passes_the_checker() {
    let found = errors(with());
    assert!(found.is_empty(), "{found:#?}");
}

#[test]
fn zones_answer_for_hosts_published_names_and_mail() {
    let w = with();
    let internal = w.domains.internal.as_str();
    let public = w.domains.public.as_str();
    let inside = zone(w, DnsView::Internal, internal);
    let split = zone(w, DnsView::Internal, public);
    let outside = zone(w, DnsView::Public, public);
    assert!(outside.host.is_none());
    let server = inside
        .host
        .as_ref()
        .and_then(|id| w.hosts.iter().find(|h| &h.id == id));
    assert_eq!(server.map(|h| h.role), Some(HostRole::DomainController));

    for h in inside_hosts(w) {
        let z = zone(w, DnsView::Internal, &h.dns_domain);
        let name = h.hostname.to_ascii_lowercase();
        let got = records(z, &name);
        for a in &h.addresses {
            if w.address_plan
                .subnets
                .iter()
                .any(|s| s.id == a.subnet && s.zone == Zone::Public)
            {
                continue;
            }
            assert!(got.contains(&&DnsData::A(a.ip)), "{name}: {got:?}");
            // And the address points back.
            let o = a.ip.octets();
            let reverse = zone(
                w,
                DnsView::Internal,
                &format!("{}.{}.{}.in-addr.arpa", o[2], o[1], o[0]),
            );
            assert!(
                records(reverse, &o[3].to_string()).contains(&&DnsData::Ptr(h.fqdn.clone())),
                "{name}: no PTR"
            );
            if let Some(ip6) = a.ip6 {
                assert!(got.contains(&&DnsData::Aaaa(ip6)));
            }
        }
    }
    // The directory domain itself is answered by the domain controllers.
    assert!(!records(inside, "@").is_empty());
    // Published names: public addresses outside, private ones inside, and no leak.
    for s in &w.domains.subdomains {
        let host = w
            .hosts
            .iter()
            .find(|h| Some(&h.id) == s.host.as_ref())
            .unwrap_or_else(|| panic!("host of {}", s.name));
        let label = s
            .name
            .strip_suffix(&format!(".{public}"))
            .unwrap_or_else(|| panic!("{}", s.name));
        let ip = host.public_ip.unwrap_or_else(|| panic!("public ip"));
        assert!(
            records(outside, label).contains(&&DnsData::A(ip)),
            "{label}"
        );
        assert!(!records(split, label).is_empty(), "{label} inside");
    }
    let private = |ip: &Ipv4Addr| ip.is_private();
    for r in &outside.records {
        if let DnsData::A(ip) = &r.data {
            assert!(!private(ip), "{ip} published");
        }
    }
    assert!(
        !w.content
            .dns_zones
            .iter()
            .any(|z| z.view == DnsView::Public && z.name != public)
    );
    // Mail.
    let mx = records(split, "@")
        .into_iter()
        .filter(|d| matches!(d, DnsData::Mx { .. }))
        .count();
    assert_eq!(mx, 1);
    // Aliases are aliases and nothing else.
    let aliases: Vec<&DnsRecord> = inside
        .records
        .iter()
        .filter(|r| matches!(r.data, DnsData::Cname(_)))
        .collect();
    assert!(!aliases.is_empty());
    for a in aliases {
        assert_eq!(records(inside, &a.name).len(), 1, "{}", a.name);
    }
    // There are IPv6 reverse zones in a dual-stack world.
    assert!(
        w.content
            .dns_zones
            .iter()
            .any(|z| z.name.ends_with(".ip6.arpa"))
    );
    // The server that answers lists its zones among its content.
    let persona = server
        .map(|h| derive_persona(w, &h.id).unwrap_or_else(|e| panic!("persona: {e}")))
        .unwrap_or_else(|| panic!("no server"));
    assert!(
        persona
            .content_roots
            .iter()
            .any(|c| c.name == format!("dns-{internal}"))
    );
}

#[test]
fn routers_and_switches_are_configured() {
    let w = with();
    let mut routers = 0;
    let mut switches = 0;
    for h in w
        .hosts
        .iter()
        .filter(|h| matches!(h.role, HostRole::Router | HostRole::Switch))
    {
        let d = w
            .content
            .device_configs
            .iter()
            .find(|d| d.host == h.id)
            .unwrap_or_else(|| panic!("no configuration for {}", h.hostname));
        assert_eq!(d.hostname, h.hostname);
        assert!(!d.interfaces.is_empty());
        assert!(!d.admins.is_empty());
        assert!(!d.routes.is_empty());
        assert!(!d.dns_servers.is_empty());
        assert!(d.policies.is_empty() && d.tunnels.is_empty() && d.vpn_users.is_empty());
        for a in &d.admins {
            assert!(w.tokens.slots.iter().any(|s| s.id == a.password_slot));
        }
        if h.role == HostRole::Switch {
            switches += 1;
            assert!(!d.vlans.is_empty());
            let ids: BTreeSet<u16> = d.vlans.iter().map(|v| v.id).collect();
            assert_eq!(ids.len(), d.vlans.len(), "VLAN numbers repeat");
        } else {
            routers += 1;
            assert!(d.vlans.is_empty());
        }
    }
    assert!(routers > 0 && switches > 0, "{routers} {switches}");
    let ids: BTreeSet<&str> = w
        .content
        .device_configs
        .iter()
        .map(|d| d.id.as_str())
        .collect();
    assert_eq!(ids.len(), w.content.device_configs.len());
}

#[test]
fn ipv6_policies_mirror_what_can_happen_on_ipv6() {
    let w = with();
    let mut published_rules = 0;
    let mut any = 0;
    for d in &w.content.device_configs {
        let names: BTreeSet<&str> = d
            .addresses6
            .iter()
            .map(|a| a.name.as_str())
            .chain(d.address_groups6.iter().map(|g| g.name.as_str()))
            .chain(["all"])
            .collect();
        let last = d.policies.iter().map(|p| p.number).max().unwrap_or(0);
        for (i, p) in d.policies6.iter().enumerate() {
            any += 1;
            assert_eq!(p.number, last + 1 + u32::try_from(i).unwrap_or(0));
            assert_ne!(p.dst_zone, "wan");
            assert!(!p.src.is_empty() && !p.dst.is_empty());
            for n in p.src.iter().chain(&p.dst) {
                assert!(names.contains(n.as_str()), "{n} is not defined");
            }
            if p.src_zone == "wan" {
                published_rules += usize::from(p.dst.iter().any(|n| n.ends_with("-public")));
            }
        }
        for a in &d.addresses6 {
            if let Some(id) = &a.host {
                let h = w
                    .hosts
                    .iter()
                    .find(|h| &h.id == id)
                    .unwrap_or_else(|| panic!("host"));
                let at = a.network.network();
                assert!(
                    h.addresses.iter().any(|x| x.ip6 == Some(at)) || h.public_ip6 == Some(at),
                    "{}",
                    a.name
                );
            }
        }
    }
    assert!(any > 0, "no IPv6 policy at all");
    assert!(published_rules > 0, "nothing reaches a published server");
}

#[test]
fn a_refresh_only_appends_records() {
    let w0 = with();
    let later = Timestamp::from_unix_seconds(w0.meta.reference_time.unix_seconds() + 60 * 86_400)
        .unwrap_or(w0.meta.reference_time);
    let (w1, report) =
        refresh(w0, later, &common::packs(), &common::catalog()).unwrap_or_else(|e| panic!("{e}"));
    assert!(report.hired > 0);
    let mut grown = 0;
    for old in &w0.content.dns_zones {
        let new = w1
            .content
            .dns_zones
            .iter()
            .find(|z| z.id == old.id)
            .unwrap_or_else(|| panic!("zone {} went away", old.name));
        assert_eq!(
            (&new.name, new.view, &new.host),
            (&old.name, old.view, &old.host)
        );
        assert!(new.records.starts_with(&old.records), "{}", old.name);
        grown += new.records.len() - old.records.len();
    }
    assert!(grown > 0, "no record for any new workstation");
    let known: BTreeSet<_> = w0.hosts.iter().map(|h| h.id.clone()).collect();
    for h in w1.hosts.iter().filter(|h| !known.contains(&h.id)) {
        let z = zone(&w1, DnsView::Internal, &h.dns_domain);
        assert!(!records(z, &h.hostname.to_ascii_lowercase()).is_empty());
    }
    let found: Vec<Finding> = errors(&w1)
        .into_iter()
        .filter(|f| f.rule == Rule::Dns)
        .collect();
    assert!(found.is_empty(), "{found:#?}");

    // A record taken away is not a refresh.
    let mut forged = w1.clone();
    if let Some(z) = forged.content.dns_zones.first_mut() {
        z.records.remove(0);
    }
    assert!(rsh_world::verify_refresh(w0, &forged).is_err());
}

fn dns_findings(w: &World) -> usize {
    errors(w).iter().filter(|f| f.rule == Rule::Dns).count()
}

fn corrupt(edit: impl FnOnce(&mut Vec<DnsZone>)) -> usize {
    let mut w = with().clone();
    edit(&mut w.content.dns_zones);
    dns_findings(&w)
}

#[test]
fn the_checker_sees_contradictions() {
    let internal = with().domains.internal.clone();
    let push = |name: &str, data: DnsData| {
        let record = DnsRecord {
            name: name.to_owned(),
            data,
        };
        let internal = internal.clone();
        corrupt(move |zones| {
            if let Some(z) = zones.iter_mut().find(|z| z.name == internal) {
                z.records.push(record);
            }
        })
    };
    assert_eq!(dns_findings(with()), 0);
    let stray = IpAddr::from([192, 0, 2, 200]);
    if let IpAddr::V4(ip) = stray {
        assert!(push("stray", DnsData::A(ip)) > 0);
    }
    assert!(push("dangling", DnsData::Cname("nowhere.invalid".into())) > 0);
    assert!(
        push(
            "@",
            DnsData::Mx {
                preference: 5,
                exchange: "nowhere.invalid".into()
            }
        ) > 0
    );
    // A forward zone emptied: its hosts no longer resolve.
    let name = internal.clone();
    assert!(
        corrupt(move |zones| {
            if let Some(z) = zones.iter_mut().find(|z| z.name == name) {
                z.records.clear();
            }
        }) > 0
    );
    // A zone that is somebody else's.
    assert!(
        corrupt(|zones| {
            if let Some(z) = zones.first_mut() {
                z.name = "somebody-else.invalid".into();
            }
        }) > 0
    );
    // A pointer to the wrong name.
    assert!(
        corrupt(|zones| {
            if let Some(r) = zones
                .iter_mut()
                .find(|z| z.name.ends_with(".in-addr.arpa"))
                .and_then(|z| z.records.first_mut())
            {
                r.data = DnsData::Ptr("wrong.invalid".into());
            }
        }) > 0
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(6))]

    #[test]
    fn any_world_with_zones_is_consistent_and_deterministic(
        seed in any::<u64>(),
        people in 20u32..500,
    ) {
        let s = everything(people);
        let a = make(seed, &s);
        let found = errors(&a);
        prop_assert!(found.is_empty(), "{:#?}", found);
        let b = make(seed, &s);
        prop_assert_eq!(
            canonical_bytes(&a).unwrap_or_default(),
            canonical_bytes(&b).unwrap_or_default()
        );
    }
}

#[test]
fn zones_name_their_server_services_and_mail_policy() {
    let w = with();
    let internal = w.domains.internal.as_str();
    let dc = w
        .hosts
        .iter()
        .find(|h| h.role == HostRole::DomainController)
        .expect("a domain controller");
    let ns = DnsData::Ns(dc.fqdn.clone());
    for z in &w.content.dns_zones {
        if z.view == DnsView::Internal {
            assert!(records(z, "@").contains(&&ns), "{} names no server", z.name);
        }
    }
    let inside = zone(w, DnsView::Internal, internal);
    for (name, port) in [
        ("_ldap._tcp", 389),
        ("_kerberos._tcp", 88),
        ("_kerberos._udp", 88),
        ("_kpasswd._tcp", 464),
        ("_gc._tcp", 3268),
    ] {
        let want = DnsData::Srv {
            priority: 0,
            weight: 100,
            port,
            target: dc.fqdn.clone(),
        };
        assert!(records(inside, name).contains(&&want), "{name}");
    }
    let mail = w.domains.mail.as_str();
    for view in [DnsView::Internal, DnsView::Public] {
        let z = zone(w, view, mail);
        assert!(records(z, "@").contains(&&DnsData::Txt("v=spf1 mx -all".into())));
        let dmarc = DnsData::Txt(format!(
            "v=DMARC1; p=quarantine; rua=mailto:postmaster@{mail}"
        ));
        assert!(records(z, "_dmarc").contains(&&dmarc));
    }
    let smtp = w
        .hosts
        .iter()
        .find(|h| h.role == HostRole::MailServer)
        .expect("a mail server");
    let mail_zone = zone(w, DnsView::Internal, mail);
    assert!(records(mail_zone, "_imaps._tcp").iter().any(|d| matches!(
        d,
        DnsData::Srv { port: 993, target, .. } if target == &smtp.fqdn
    )));
}

#[test]
fn service_records_pointing_nowhere_are_found() {
    let internal = with().domains.internal.clone();
    for data in [
        DnsData::Ns("nowhere.invalid".into()),
        DnsData::Srv {
            priority: 0,
            weight: 0,
            port: 389,
            target: "nowhere.invalid".into(),
        },
        DnsData::Txt("a\u{7}b".into()),
    ] {
        let mut w = with().clone();
        let z = w
            .content
            .dns_zones
            .iter_mut()
            .find(|z| z.view == DnsView::Internal && z.name == internal)
            .expect("the internal zone");
        z.records.push(DnsRecord {
            name: "broken".into(),
            data: data.clone(),
        });
        assert!(dns_findings(&w) > 0, "{data:?}");
    }
}

#[test]
fn ipv6_routes_mirror_the_ipv4_ones() {
    let w = with();
    let networks6: BTreeSet<String> = w
        .address_plan
        .subnets
        .iter()
        .filter_map(|s| s.network6.map(|n| n.to_string()))
        .collect();
    let mut seen = 0;
    for d in &w.content.device_configs {
        assert!(d.routes6.len() <= d.routes.len());
        for r in &d.routes6 {
            seen += 1;
            assert!(
                r.destination.prefix() == 0 || networks6.contains(&r.destination.to_string()),
                "{}",
                r.destination
            );
            // The same interface, distance and comment as a route of the IPv4 table.
            assert!(d.routes.iter().any(|v4| v4.interface == r.interface
                && v4.distance == r.distance
                && v4.comment == r.comment));
            assert!(
                w.address_plan
                    .subnets
                    .iter()
                    .filter_map(|s| s.network6)
                    .any(|n| n.contains(r.gateway))
                    || w.hosts.iter().any(|h| h.public_ip6 == Some(r.gateway)),
                "gateway {}",
                r.gateway
            );
        }
        if d.routes.iter().any(|r| r.destination.prefix() == 0) {
            assert!(d.routes6.iter().any(|r| r.destination.prefix() == 0));
        }
    }
    assert!(seen > 0);
}

#[track_caller]
fn expect_error(w: &World, rule: Rule, message: &str) {
    let found = errors(w);
    assert!(
        found
            .iter()
            .any(|f| f.rule == rule && f.message.contains(message)),
        "expected {rule:?} `{message}`, got {found:#?}"
    );
}

/// An address the organisation has inside.
fn an_internal_address(w: &World) -> Ipv4Addr {
    w.hosts
        .iter()
        .flat_map(|h| &h.addresses)
        .map(|a| a.ip)
        .next()
        .expect("a host with an address")
}

#[test]
fn an_alias_stands_alone_under_its_name() {
    let mut w = with().clone();
    let internal = w.domains.internal.clone();
    let ip = an_internal_address(&w);
    let target = w
        .hosts
        .iter()
        .find(|h| h.addresses.first().is_some_and(|a| a.ip == ip))
        .map(|h| format!("{}.{}", h.hostname.to_ascii_lowercase(), h.dns_domain))
        .expect("the host");
    let z = w
        .content
        .dns_zones
        .iter_mut()
        .find(|z| z.view == DnsView::Internal && z.name == internal)
        .expect("the internal zone");
    z.records.push(DnsRecord {
        name: "twofold".into(),
        data: DnsData::Cname(target),
    });
    // The alias by itself is fine; with an address of its own it is not.
    assert_eq!(dns_findings(&w), 0, "{:#?}", errors(&w));
    let z = w
        .content
        .dns_zones
        .iter_mut()
        .find(|z| z.view == DnsView::Internal && z.name == internal)
        .expect("the internal zone");
    z.records.push(DnsRecord {
        name: "twofold".into(),
        data: DnsData::A(ip),
    });
    expect_error(&w, Rule::Dns, "is an alias and something else");
}

#[test]
fn the_public_view_gives_no_internal_address() {
    let mut w = with().clone();
    let ip = an_internal_address(&w);
    let public = w.domains.public.clone();
    let z = w
        .content
        .dns_zones
        .iter_mut()
        .find(|z| z.view == DnsView::Public && z.name == public)
        .expect("the public zone");
    z.records.push(DnsRecord {
        name: "inside".into(),
        data: DnsData::A(ip),
    });
    expect_error(&w, Rule::Dns, "which no host has on that side");
}

#[test]
fn device_settings_name_things_that_exist() {
    let mut w = with().clone();
    let d = w
        .content
        .device_configs
        .iter_mut()
        .find(|d| !d.policies6.is_empty())
        .expect("a device with IPv6 policies");
    d.policies6[0].src.push("no-such-object6".into());
    expect_error(&w, Rule::DanglingReference, "`no-such-object6`");

    let mut w = with().clone();
    let v = w
        .content
        .device_configs
        .iter_mut()
        .find_map(|d| d.vlans.first_mut())
        .expect("a VLAN");
    v.subnet = rsh_world::model::SubnetId("subnet-99999".into());
    expect_error(&w, Rule::DanglingReference, "`subnet-99999`");
}
