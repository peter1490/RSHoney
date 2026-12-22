//! Identifiers, references, management chains, token ledger and limits.

use std::collections::{BTreeMap, BTreeSet};

use super::{Rule, Sink, path};
use crate::model::{FlowSource, Issuer, MailParty, Principal, TextOrigin, World};

fn ids<'w, T>(
    sink: &mut Sink,
    collection: &str,
    items: &'w [T],
    id: impl Fn(&'w T) -> &'w str,
) -> BTreeSet<&'w str> {
    let mut set = BTreeSet::new();
    for item in items {
        let i = id(item);
        if !set.insert(i) {
            sink.error(
                Rule::DuplicateId,
                path(collection, i, ""),
                format!("identifier `{i}` is used twice"),
            );
        }
    }
    set
}

pub(super) fn check(w: &World, sink: &mut Sink) {
    let sites = ids(sink, "sites", &w.sites, |s| s.id.as_str());
    let subnets = ids(sink, "address_plan.subnets", &w.address_plan.subnets, |s| {
        s.id.as_str()
    });
    ids(sink, "partners", &w.partners, |p| p.id.as_str());
    let depts = ids(sink, "departments", &w.departments, |d| d.id.as_str());
    let people = ids(sink, "people", &w.people, |p| p.id.as_str());
    let groups = ids(sink, "groups", &w.groups, |g| g.id.as_str());
    let services = ids(sink, "service_accounts", &w.service_accounts, |s| {
        s.id.as_str()
    });
    let hosts = ids(sink, "hosts", &w.hosts, |h| h.id.as_str());
    let certs = ids(sink, "certificates", &w.certificates, |c| c.id.as_str());
    ids(sink, "admin_relations", &w.admin_relations, |a| {
        a.id.as_str()
    });
    ids(sink, "flows", &w.flows, |f| f.id.as_str());
    let c = &w.content;
    let mailboxes = ids(sink, "mailboxes", &c.mailboxes, |m| m.id.as_str());
    let threads = ids(sink, "threads", &c.threads, |t| t.id.as_str());
    let messages = ids(sink, "messages", &c.messages, |m| m.id.as_str());
    let trees = ids(sink, "file_trees", &c.file_trees, |t| t.id.as_str());
    ids(sink, "cms_sites", &c.cms_sites, |s| s.id.as_str());
    ids(sink, "device_configs", &c.device_configs, |d| d.id.as_str());
    ids(sink, "dns_zones", &c.dns_zones, |z| z.id.as_str());
    ids(sink, "directory", &c.directory, |d| d.dn.as_str());
    ids(sink, "shells", &c.shells, |s| s.id.as_str());
    let streams = ids(sink, "log_streams", &c.log_streams, |l| l.id.as_str());
    ids(sink, "log_segments", &c.log_segments, |l| l.id.as_str());
    let slots = ids(sink, "tokens.slots", &w.tokens.slots, |s| s.id.as_str());
    let imported = ids(sink, "imported", &w.imported, |i| i.id.as_str());

    let dangling = |sink: &mut Sink, set: &BTreeSet<&str>, kind: &str, target: &str, at: String| {
        if !set.contains(target) {
            sink.error(
                Rule::DanglingReference,
                at,
                format!("{kind} `{target}` does not exist"),
            );
        }
    };

    for s in &w.address_plan.subnets {
        dangling(
            sink,
            &sites,
            "site",
            s.site.as_str(),
            path("address_plan.subnets", &s.id, "site"),
        );
    }
    for d in &w.domains.subdomains {
        if let Some(h) = &d.host {
            dangling(
                sink,
                &hosts,
                "host",
                h.as_str(),
                path("domains.subdomains", &d.name, "host"),
            );
        }
    }
    for d in &w.departments {
        if let Some(h) = &d.head {
            dangling(
                sink,
                &people,
                "person",
                h.as_str(),
                path("departments", &d.id, "head"),
            );
        }
    }
    for p in &w.people {
        dangling(
            sink,
            &depts,
            "department",
            p.department.as_str(),
            path("people", &p.id, "department"),
        );
        dangling(
            sink,
            &sites,
            "site",
            p.site.as_str(),
            path("people", &p.id, "site"),
        );
        if let Some(m) = &p.manager {
            dangling(
                sink,
                &people,
                "person",
                m.as_str(),
                path("people", &p.id, "manager"),
            );
        }
    }
    let principal = |sink: &mut Sink, pr: &Principal, at: String| match pr {
        Principal::Person(id) => {
            if !people.contains(id.as_str()) {
                sink.error(
                    Rule::DanglingReference,
                    at,
                    format!("person `{id}` does not exist"),
                );
            }
        }
        Principal::Service(id) => {
            if !services.contains(id.as_str()) {
                sink.error(
                    Rule::DanglingReference,
                    at,
                    format!("service account `{id}` does not exist"),
                );
            }
        }
        Principal::Group(id) => {
            if !groups.contains(id.as_str()) {
                sink.error(
                    Rule::DanglingReference,
                    at,
                    format!("group `{id}` does not exist"),
                );
            }
        }
        Principal::Host(id) => {
            if !hosts.contains(id.as_str()) {
                sink.error(
                    Rule::DanglingReference,
                    at,
                    format!("host `{id}` does not exist"),
                );
            }
        }
    };
    for g in &w.groups {
        for m in &g.members {
            principal(sink, m, path("groups", &g.id, "members"));
        }
        if let Some(d) = &g.department {
            dangling(
                sink,
                &depts,
                "department",
                d.as_str(),
                path("groups", &g.id, "department"),
            );
        }
    }
    for s in &w.service_accounts {
        if let Some(h) = &s.host {
            dangling(
                sink,
                &hosts,
                "host",
                h.as_str(),
                path("service_accounts", &s.id, "host"),
            );
        }
        dangling(
            sink,
            &people,
            "person",
            s.owner.as_str(),
            path("service_accounts", &s.id, "owner"),
        );
    }
    for h in &w.hosts {
        dangling(
            sink,
            &sites,
            "site",
            h.site.as_str(),
            path("hosts", &h.id, "site"),
        );
        if let Some(o) = &h.owner {
            dangling(
                sink,
                &people,
                "person",
                o.as_str(),
                path("hosts", &h.id, "owner"),
            );
        }
        for a in &h.addresses {
            dangling(
                sink,
                &subnets,
                "subnet",
                a.subnet.as_str(),
                path("hosts", &h.id, "addresses"),
            );
        }
    }
    let ca_certs: BTreeSet<&str> = w
        .certificates
        .iter()
        .filter(|c| c.is_ca)
        .map(|c| c.id.as_str())
        .collect();
    for c in &w.certificates {
        dangling(
            sink,
            &hosts,
            "host",
            c.host.as_str(),
            path("certificates", &c.id, "host"),
        );
        if let Some(p) = &c.predecessor {
            dangling(
                sink,
                &certs,
                "certificate",
                p.as_str(),
                path("certificates", &c.id, "predecessor"),
            );
        }
        if let Issuer::InternalCa { ca } = &c.issuer {
            if !certs.contains(ca.as_str()) {
                dangling(
                    sink,
                    &certs,
                    "certificate",
                    ca.as_str(),
                    path("certificates", &c.id, "issuer"),
                );
            } else if !ca_certs.contains(ca.as_str()) {
                sink.error(
                    Rule::CertificateChain,
                    path("certificates", &c.id, "issuer"),
                    format!("issuer `{ca}` is not a CA certificate"),
                );
            }
        }
    }
    for a in &w.admin_relations {
        dangling(
            sink,
            &people,
            "person",
            a.person.as_str(),
            path("admin_relations", &a.id, "person"),
        );
        dangling(
            sink,
            &hosts,
            "host",
            a.host.as_str(),
            path("admin_relations", &a.id, "host"),
        );
    }
    for f in &w.flows {
        dangling(
            sink,
            &hosts,
            "host",
            f.to.as_str(),
            path("flows", &f.id, "to"),
        );
        match &f.from {
            FlowSource::Host(h) => dangling(
                sink,
                &hosts,
                "host",
                h.as_str(),
                path("flows", &f.id, "from"),
            ),
            FlowSource::Subnet(s) => dangling(
                sink,
                &subnets,
                "subnet",
                s.as_str(),
                path("flows", &f.id, "from"),
            ),
            FlowSource::Internet => {}
        }
    }
    for m in &c.mailboxes {
        dangling(
            sink,
            &people,
            "person",
            m.owner.as_str(),
            path("mailboxes", &m.id, "owner"),
        );
        dangling(
            sink,
            &hosts,
            "host",
            m.host.as_str(),
            path("mailboxes", &m.id, "host"),
        );
    }
    for t in &c.threads {
        for p in &t.participants {
            dangling(
                sink,
                &people,
                "person",
                p.as_str(),
                path("threads", &t.id, "participants"),
            );
        }
    }
    let tree_paths: BTreeMap<&str, BTreeSet<&str>> = c
        .file_trees
        .iter()
        .map(|t| {
            (
                t.id.as_str(),
                t.entries.iter().map(|e| e.path.as_str()).collect(),
            )
        })
        .collect();
    for m in &c.messages {
        dangling(
            sink,
            &threads,
            "thread",
            m.thread.as_str(),
            path("messages", &m.id, "thread"),
        );
        if let Some(r) = &m.in_reply_to {
            dangling(
                sink,
                &messages,
                "message",
                r.as_str(),
                path("messages", &m.id, "in_reply_to"),
            );
        }
        for p in std::iter::once(&m.from).chain(&m.to).chain(&m.cc) {
            if let MailParty::Person(id) = p {
                dangling(
                    sink,
                    &people,
                    "person",
                    id.as_str(),
                    path("messages", &m.id, "parties"),
                );
            }
        }
        for d in &m.deliveries {
            dangling(
                sink,
                &mailboxes,
                "mailbox",
                d.mailbox.as_str(),
                path("messages", &m.id, "deliveries"),
            );
        }
        for a in &m.attachments {
            if let Some(doc) = &a.document {
                match tree_paths.get(doc.tree.as_str()) {
                    None => dangling(
                        sink,
                        &trees,
                        "file tree",
                        doc.tree.as_str(),
                        path("messages", &m.id, "attachments"),
                    ),
                    Some(paths) if !paths.contains(doc.path.as_str()) => sink.error(
                        Rule::DanglingReference,
                        path("messages", &m.id, "attachments"),
                        format!("file `{}` is not in {}", doc.path, doc.tree),
                    ),
                    Some(_) => {}
                }
            }
        }
        if let TextOrigin::Imported { id } = &m.origin {
            dangling(
                sink,
                &imported,
                "imported content",
                id.as_str(),
                path("messages", &m.id, "origin"),
            );
        }
    }
    for t in &c.file_trees {
        dangling(
            sink,
            &hosts,
            "host",
            t.host.as_str(),
            path("file_trees", &t.id, "host"),
        );
        if let Some(o) = &t.owner {
            dangling(
                sink,
                &people,
                "person",
                o.as_str(),
                path("file_trees", &t.id, "owner"),
            );
        }
        if let Some(d) = &t.department {
            dangling(
                sink,
                &depts,
                "department",
                d.as_str(),
                path("file_trees", &t.id, "department"),
            );
        }
        let mut seen = BTreeSet::new();
        for e in &t.entries {
            if !seen.insert(e.path.as_str()) {
                sink.error(
                    Rule::DuplicateId,
                    path("file_trees", &t.id, &format!("entries[{}]", e.path)),
                    "path used twice",
                );
            }
            if let Some(o) = &e.owner {
                dangling(
                    sink,
                    &people,
                    "person",
                    o.as_str(),
                    path("file_trees", &t.id, &format!("entries[{}].owner", e.path)),
                );
            }
            if let Some(TextOrigin::Imported { id }) = &e.origin {
                dangling(
                    sink,
                    &imported,
                    "imported content",
                    id.as_str(),
                    path("file_trees", &t.id, "entries.origin"),
                );
            }
        }
    }
    for s in &c.cms_sites {
        dangling(
            sink,
            &hosts,
            "host",
            s.host.as_str(),
            path("cms_sites", &s.id, "host"),
        );
        let logins: BTreeSet<&str> = s.users.iter().map(|u| u.login.as_str()).collect();
        for u in &s.users {
            if let Some(p) = &u.person {
                dangling(
                    sink,
                    &people,
                    "person",
                    p.as_str(),
                    path("cms_sites", &s.id, "users"),
                );
            }
        }
        for p in &s.posts {
            dangling(
                sink,
                &logins,
                "CMS user",
                p.author.as_str(),
                path("cms_sites", &s.id, &format!("posts[{}].author", p.number)),
            );
        }
    }
    for z in &c.dns_zones {
        if let Some(h) = &z.host {
            dangling(
                sink,
                &hosts,
                "host",
                h.as_str(),
                path("dns_zones", &z.id, "host"),
            );
        }
    }
    for d in &c.device_configs {
        let at = |f: &str| path("device_configs", &d.id, f);
        dangling(sink, &hosts, "host", d.host.as_str(), at("host"));
        for i in &d.interfaces {
            dangling(
                sink,
                &subnets,
                "subnet",
                i.subnet.as_str(),
                at("interfaces"),
            );
        }
        for u in &d.vpn_users {
            if let Some(p) = &u.person {
                dangling(sink, &people, "person", p.as_str(), at("vpn_users"));
            }
            if let Some(s) = &u.password_slot {
                dangling(sink, &slots, "slot", s.as_str(), at("vpn_users"));
            }
        }
        for g in &d.vpn_groups {
            if let Some(id) = &g.directory_group {
                dangling(sink, &groups, "group", id.as_str(), at("vpn_groups"));
            }
        }
        for t in &d.tunnels {
            dangling(sink, &hosts, "host", t.peer.as_str(), at("tunnels"));
            dangling(sink, &slots, "slot", t.psk_slot.as_str(), at("tunnels"));
        }
        for s in &d.directory_servers {
            dangling(
                sink,
                &hosts,
                "host",
                s.host.as_str(),
                at("directory_servers"),
            );
            dangling(
                sink,
                &services,
                "service account",
                s.bind_account.as_str(),
                at("directory_servers"),
            );
            dangling(
                sink,
                &slots,
                "slot",
                s.password_slot.as_str(),
                at("directory_servers"),
            );
        }
        for a in &d.admins {
            if let Some(p) = &a.person {
                dangling(sink, &people, "person", p.as_str(), at("admins"));
            }
            dangling(sink, &slots, "slot", a.password_slot.as_str(), at("admins"));
        }
        for p in &d.policies {
            if let Some(by) = &p.created_by {
                dangling(sink, &people, "person", by.as_str(), at("policies"));
            }
        }
        for v in &d.vlans {
            dangling(sink, &subnets, "subnet", v.subnet.as_str(), at("vlans"));
        }
        for a in &d.addresses6 {
            if let Some(h) = &a.host {
                dangling(sink, &hosts, "host", h.as_str(), at("addresses6"));
            }
            if let Some(s) = &a.subnet {
                dangling(sink, &subnets, "subnet", s.as_str(), at("addresses6"));
            }
        }
        let objects6: BTreeSet<&str> = d
            .addresses6
            .iter()
            .map(|a| a.name.as_str())
            .chain(d.address_groups6.iter().map(|g| g.name.as_str()))
            .chain(std::iter::once("all"))
            .collect();
        for g in &d.address_groups6 {
            for m in &g.members {
                dangling(sink, &objects6, "address object", m, at("address_groups6"));
            }
        }
        for p in &d.policies6 {
            for name in p.src.iter().chain(&p.dst) {
                dangling(sink, &objects6, "address object", name, at("policies6"));
            }
            if let Some(by) = &p.created_by {
                dangling(sink, &people, "person", by.as_str(), at("policies6"));
            }
        }
        if let Some(s) = &d.snmp {
            dangling(sink, &slots, "slot", s.community_slot.as_str(), at("snmp"));
        }
    }
    for s in &c.shells {
        dangling(
            sink,
            &hosts,
            "host",
            s.host.as_str(),
            path("shells", &s.id, "host"),
        );
        for h in &s.histories {
            if let Some(p) = &h.person {
                dangling(
                    sink,
                    &people,
                    "person",
                    p.as_str(),
                    path("shells", &s.id, "histories"),
                );
            }
        }
    }
    for l in &c.log_streams {
        dangling(
            sink,
            &hosts,
            "host",
            l.host.as_str(),
            path("log_streams", &l.id, "host"),
        );
    }
    for s in &c.log_segments {
        dangling(
            sink,
            &streams,
            "log stream",
            s.stream.as_str(),
            path("log_segments", &s.id, "stream"),
        );
    }
    for s in &w.tokens.slots {
        let at = path("tokens.slots", &s.id, "context");
        for h in s.context.planted_on.iter().chain(&s.context.target_host) {
            dangling(sink, &hosts, "host", h.as_str(), at.clone());
        }
        if let Some(p) = &s.context.person {
            dangling(sink, &people, "person", p.as_str(), at.clone());
        }
    }
    let mut filled = BTreeSet::new();
    for p in &w.tokens.placements {
        if !slots.contains(p.slot.as_str()) {
            sink.error(
                Rule::TokenPlacementOrphan,
                path("tokens.placements", &p.slot, ""),
                format!("placement for unknown slot `{}`", p.slot),
            );
        }
        if !filled.insert(p.slot.as_str()) {
            sink.error(
                Rule::TokenPlacementOrphan,
                path("tokens.placements", &p.slot, ""),
                "two placements fill the same slot",
            );
        }
        if let Some(s) = w.tokens.slots.iter().find(|s| s.id == p.slot)
            && s.kind != p.kind
        {
            sink.error(
                Rule::TokenPlacementOrphan,
                path("tokens.placements", &p.slot, "kind"),
                "placement kind differs from its slot's",
            );
        }
    }

    // Management chains end.
    let manager: BTreeMap<&str, &str> = w
        .people
        .iter()
        .filter_map(|p| p.manager.as_ref().map(|m| (p.id.as_str(), m.as_str())))
        .collect();
    for p in &w.people {
        let mut cur = p.id.as_str();
        let mut steps = 0usize;
        while let Some(&next) = manager.get(cur) {
            steps += 1;
            if next == p.id.as_str() || steps > w.people.len() {
                sink.error(
                    Rule::ManagerCycle,
                    path("people", &p.id, "manager"),
                    "the management chain loops",
                );
                break;
            }
            cur = next;
        }
    }

    // Limits.
    let l = &w.meta.spec.limits;
    let total_entries: usize = c.log_segments.iter().map(|s| s.entries.len()).sum();
    let total_files: usize = c
        .file_trees
        .iter()
        .map(|t| {
            t.entries
                .iter()
                .filter(|e| e.kind == crate::model::EntryKind::File)
                .count()
        })
        .sum();
    for (what, n, limit) in [
        ("people", w.people.len(), l.max_people),
        ("hosts", w.hosts.len(), l.max_hosts),
        ("sites", w.sites.len(), l.max_sites),
        ("messages", c.messages.len(), l.max_messages),
        ("files", total_files, l.max_files),
        ("log entries", total_entries, l.max_log_entries),
        ("certificates", w.certificates.len(), l.max_certificates),
    ] {
        if n > usize::try_from(limit).unwrap_or(usize::MAX) {
            sink.error(
                Rule::LimitExceeded,
                format!("meta.spec.limits.{what}"),
                format!("{n} {what} exceed {limit}"),
            );
        }
    }
}
