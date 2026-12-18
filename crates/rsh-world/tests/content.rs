//! Each content generator references only entities of its world, consistently.

mod common;

use std::collections::BTreeSet;
use std::sync::OnceLock;

use rsh_world::model::{DirectoryKind, FolderKind, HostRole, MailParty, TreeKind, World, Zone};

fn world() -> &'static World {
    static W: OnceLock<World> = OnceLock::new();
    W.get_or_init(|| {
        let mut spec = common::spec("content", "manufacturing", "fr", 700);
        spec.sites = Some(3);
        rsh_world::generate(19, &spec, &common::packs(), &common::catalog())
            .unwrap_or_else(|e| panic!("generate: {e}"))
    })
}

#[test]
fn device_configs_follow_the_address_plan_and_the_people() {
    let w = world();
    assert!(!w.content.device_configs.is_empty());
    for d in &w.content.device_configs {
        let host = w
            .hosts
            .iter()
            .find(|h| h.id == d.host)
            .unwrap_or_else(|| panic!("host"));
        assert!(matches!(
            host.role,
            HostRole::Firewall | HostRole::VpnGateway
        ));
        assert_eq!(d.hostname, host.hostname);
        for i in &d.interfaces {
            let s = w
                .address_plan
                .subnets
                .iter()
                .find(|s| s.id == i.subnet)
                .unwrap_or_else(|| panic!("subnet"));
            assert!(s.network.contains(i.ip));
        }
        for u in &d.vpn_users {
            match &u.person {
                Some(p) => {
                    let p = w
                        .people
                        .iter()
                        .find(|x| &x.id == p)
                        .unwrap_or_else(|| panic!("person"));
                    assert!(p.privileges.vpn && !p.disabled);
                    assert_eq!(u.name, p.account);
                }
                None => assert!(
                    u.password_slot.is_some(),
                    "local VPN user without a credential slot"
                ),
            }
        }
        for a in d.admins.iter().filter_map(|a| a.person.as_ref()) {
            let p = w
                .people
                .iter()
                .find(|x| &x.id == a)
                .unwrap_or_else(|| panic!("admin"));
            assert!(
                p.privileges.network_admin
                    || w.admin_relations
                        .iter()
                        .any(|r| r.person == p.id && r.host == d.host)
            );
        }
        for s in &d.directory_servers {
            let svc = w
                .service_accounts
                .iter()
                .find(|x| x.id == s.bind_account)
                .unwrap_or_else(|| panic!("svc"));
            assert_eq!(svc.purpose, "ldapbind");
            assert_eq!(svc.host.as_ref(), Some(&d.host));
            let dc = w
                .hosts
                .iter()
                .find(|h| h.id == s.host)
                .unwrap_or_else(|| panic!("dc"));
            assert_eq!(dc.role, HostRole::DomainController);
            assert!(
                w.content.directory.iter().any(|e| e.dn == s.bind_dn),
                "bind DN not in the directory"
            );
        }
        for p in &d.policies {
            for name in p.src.iter().chain(&p.dst) {
                let known = name == "all"
                    || d.addresses.iter().any(|a| &a.name == name)
                    || d.address_groups.iter().any(|g| &g.name == name)
                    || d.vpn_groups.iter().any(|g| &g.name == name);
                assert!(known, "policy {} uses unknown object `{name}`", p.name);
            }
        }
    }
    // Site-to-site tunnels share one pre-shared key slot at both ends.
    let mut by_slot: std::collections::BTreeMap<String, usize> = Default::default();
    for d in &w.content.device_configs {
        for t in &d.tunnels {
            *by_slot.entry(t.psk_slot.to_string()).or_insert(0) += 1;
        }
    }
    assert!(!by_slot.is_empty(), "three sites but no tunnel");
    assert!(by_slot.values().all(|&n| n == 2), "{by_slot:?}");
}

#[test]
fn mail_is_delivered_to_its_participants_only() {
    let w = world();
    assert!(!w.content.messages.is_empty());
    for m in &w.content.messages {
        let mut parties: BTreeSet<String> = BTreeSet::new();
        for p in std::iter::once(&m.from).chain(&m.to).chain(&m.cc) {
            if let MailParty::Person(id) = p {
                parties.insert(id.to_string());
            }
        }
        for d in &m.deliveries {
            let mbx = w
                .content
                .mailboxes
                .iter()
                .find(|b| b.id == d.mailbox)
                .unwrap_or_else(|| panic!("mailbox"));
            assert!(
                parties.contains(mbx.owner.as_str()),
                "{} delivered to a non-participant",
                m.id
            );
            if let FolderKind::Custom(f) = &d.folder {
                assert!(mbx.custom_folders.contains(f));
            }
        }
        let thread = w
            .content
            .threads
            .iter()
            .find(|t| t.id == m.thread)
            .unwrap_or_else(|| panic!("thread"));
        for p in &parties {
            assert!(thread.participants.iter().any(|x| x.as_str() == p));
        }
    }
    // Mail is mostly sent in working hours.
    let cal = &w.organisation.calendar;
    let internal: Vec<_> = w
        .content
        .messages
        .iter()
        .filter(|m| matches!(m.from, MailParty::Person(_)))
        .collect();
    let working = internal
        .iter()
        .filter(|m| cal.is_working_time(m.sent.unix_seconds()))
        .count();
    assert!(
        working * 10 >= internal.len() * 9,
        "{working} of {}",
        internal.len()
    );
}

#[test]
fn files_live_on_file_servers_and_belong_to_staff() {
    let w = world();
    assert!(
        w.content
            .file_trees
            .iter()
            .any(|t| t.kind == TreeKind::Share)
    );
    assert!(
        w.content
            .file_trees
            .iter()
            .any(|t| t.kind == TreeKind::Home)
    );
    for t in &w.content.file_trees {
        let h = w
            .hosts
            .iter()
            .find(|h| h.id == t.host)
            .unwrap_or_else(|| panic!("host"));
        assert_eq!(h.role, HostRole::FileServer);
        for e in &t.entries {
            assert!(
                !e.path.starts_with('/') && !e.path.contains("//") && !e.path.contains(".."),
                "{}",
                e.path
            );
            if let Some(o) = &e.owner {
                let p = w
                    .people
                    .iter()
                    .find(|p| &p.id == o)
                    .unwrap_or_else(|| panic!("owner"));
                assert!(
                    p.account_created <= e.created,
                    "{} predates its owner's account",
                    e.path
                );
            }
        }
    }
}

#[test]
fn directory_mirrors_people_groups_and_hosts() {
    let w = world();
    let users = w
        .content
        .directory
        .iter()
        .filter(|e| e.kind == DirectoryKind::User)
        .count();
    let groups = w
        .content
        .directory
        .iter()
        .filter(|e| e.kind == DirectoryKind::Group)
        .count();
    let computers = w
        .content
        .directory
        .iter()
        .filter(|e| e.kind == DirectoryKind::Computer)
        .count();
    assert_eq!(users, w.people.len());
    assert_eq!(groups, w.groups.len());
    assert_eq!(
        computers,
        w.hosts.iter().filter(|h| h.domain_joined).count()
    );
    let dns: BTreeSet<&str> = w.content.directory.iter().map(|e| e.dn.as_str()).collect();
    for e in &w.content.directory {
        for values in e.attributes.values() {
            for v in values {
                if let rsh_world::model::AttrValue::Dn(dn) = v {
                    assert!(dns.contains(dn.as_str()), "{} points at missing {dn}", e.dn);
                }
            }
        }
    }
}

#[test]
fn cms_shells_and_logs_sit_on_the_right_hosts() {
    let w = world();
    for c in &w.content.cms_sites {
        let h = w
            .hosts
            .iter()
            .find(|h| h.id == c.host)
            .unwrap_or_else(|| panic!("host"));
        assert_eq!(h.role, HostRole::Cms);
        assert!(
            c.base_url
                .contains(h.public_names.first().map_or(&h.fqdn, |n| n))
        );
        assert!(!c.posts.is_empty() && !c.users.is_empty());
    }
    for s in &w.content.shells {
        let h = w
            .hosts
            .iter()
            .find(|h| h.id == s.host)
            .unwrap_or_else(|| panic!("host"));
        // Decoys, plus a few lived-in background servers.
        assert!(h.decoy || (h.role != HostRole::Workstation && !h.role.is_network_device()));
        for p in &s.processes {
            assert!(p.started >= h.last_boot);
        }
    }
    let now = w.meta.reference_time.unix_seconds();
    for l in &w.content.log_streams {
        let segs: Vec<_> = w
            .content
            .log_segments
            .iter()
            .filter(|s| s.stream == l.id)
            .collect();
        assert!(!segs.is_empty());
        let end = segs.iter().map(|s| s.end.unix_seconds()).max().unwrap_or(0);
        assert!(end <= now && now - end <= 3_600);
    }
}

#[test]
fn exposed_hosts_are_in_the_dmz_with_public_names() {
    let w = world();
    for h in w
        .hosts
        .iter()
        .filter(|h| h.decoy && h.exposed && h.role != HostRole::VpnGateway)
    {
        let s = w
            .address_plan
            .subnets
            .iter()
            .find(|s| h.addresses.first().is_some_and(|a| a.subnet == s.id))
            .unwrap_or_else(|| panic!("subnet"));
        assert_eq!(s.zone, Zone::Dmz, "{}", h.hostname);
        assert!(h.public_ip.is_some());
        assert!(!h.public_names.is_empty());
        assert!(
            w.domains
                .subdomains
                .iter()
                .any(|d| d.host.as_ref() == Some(&h.id))
        );
    }
}
