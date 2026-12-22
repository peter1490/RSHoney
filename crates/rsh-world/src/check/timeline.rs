//! Time-line rules: dates in order, nothing after the reference time or before the founding,
//! certificate chains, activity of departed people.

use std::collections::BTreeMap;

use rsh_core::Timestamp;

use super::{Rule, Severity, Sink, path};
use crate::model::{FolderKind, Issuer, MailParty, Person, World};

struct Clock {
    now: i64,
    founded: i64,
}

impl Clock {
    fn future(&self, sink: &mut Sink, at: String, t: Timestamp) {
        if t.unix_seconds() > self.now {
            sink.error(
                Rule::FutureDate,
                at,
                format!("{t} is after the reference time"),
            );
        }
    }

    fn founding(&self, sink: &mut Sink, at: String, t: Timestamp) {
        if t.unix_seconds() < self.founded {
            sink.error(
                Rule::BeforeFounding,
                at,
                format!("{t} is before the organisation was founded"),
            );
        }
    }
}

/// `earlier` must not be after `later`.
fn order(
    sink: &mut Sink,
    severity: Severity,
    at: String,
    earlier: (&str, Timestamp),
    later: (&str, Timestamp),
) {
    if earlier.1 > later.1 {
        sink.push(
            Rule::DateOrder,
            severity,
            at,
            format!(
                "{} {} is after {} {}",
                earlier.0, earlier.1, later.0, later.1
            ),
        );
    }
}

pub(super) fn check(w: &World, sink: &mut Sink) {
    let clock = Clock {
        now: w.meta.reference_time.unix_seconds(),
        founded: crate::calendar::Date::new(w.organisation.founded, 1, 1)
            .map_or(i64::MIN, crate::calendar::Date::midnight_utc),
    };
    use Severity::{Error, Warning};
    let people: BTreeMap<&str, &Person> = w.people.iter().map(|p| (p.id.as_str(), p)).collect();
    let hosts: BTreeMap<&str, &crate::model::Host> =
        w.hosts.iter().map(|h| (h.id.as_str(), h)).collect();
    let sites: BTreeMap<&str, &crate::model::Site> =
        w.sites.iter().map(|s| (s.id.as_str(), s)).collect();

    for s in &w.sites {
        clock.future(sink, path("sites", &s.id, "opened"), s.opened);
        clock.founding(sink, path("sites", &s.id, "opened"), s.opened);
    }
    for p in &w.people {
        let at = |f: &str| path("people", &p.id, f);
        for (f, t) in [
            ("hired", p.hired),
            ("account_created", p.account_created),
            ("password_last_set", p.password_last_set),
        ] {
            clock.future(sink, at(f), t);
        }
        clock.founding(sink, at("hired"), p.hired);
        if let Some(l) = p.left {
            clock.future(sink, at("left"), l);
            order(sink, Error, at("left"), ("hired", p.hired), ("left", l));
        }
        if let Some(l) = p.last_logon {
            clock.future(sink, at("last_logon"), l);
            order(
                sink,
                Error,
                at("last_logon"),
                ("account created", p.account_created),
                ("last logon", l),
            );
            if let Some(left) = p.left
                && l > left
            {
                sink.warn(
                    Rule::DisabledActivity,
                    at("last_logon"),
                    format!("last logon {l} after leaving {left}"),
                );
            }
        }
        order(
            sink,
            Error,
            at("password_last_set"),
            ("account created", p.account_created),
            ("password set", p.password_last_set),
        );
        if let Some(s) = sites.get(p.site.as_str()) {
            order(
                sink,
                Warning,
                at("hired"),
                ("site opened", s.opened),
                ("hired", p.hired),
            );
        }
    }
    for g in &w.groups {
        clock.future(sink, path("groups", &g.id, "created"), g.created);
        clock.founding(sink, path("groups", &g.id, "created"), g.created);
    }
    for s in &w.service_accounts {
        let at = |f: &str| path("service_accounts", &s.id, f);
        clock.future(sink, at("created"), s.created);
        clock.future(sink, at("password_last_set"), s.password_last_set);
        order(
            sink,
            Error,
            at("password_last_set"),
            ("created", s.created),
            ("password set", s.password_last_set),
        );
        if let Some(h) = s.host.as_ref().and_then(|h| hosts.get(h.as_str())) {
            order(
                sink,
                Error,
                at("created"),
                ("host installed", h.installed),
                ("created", s.created),
            );
        }
    }
    for h in &w.hosts {
        let at = |f: &str| path("hosts", &h.id, f);
        clock.future(sink, at("installed"), h.installed);
        clock.future(sink, at("last_boot"), h.last_boot);
        clock.founding(sink, at("installed"), h.installed);
        order(
            sink,
            Error,
            at("last_boot"),
            ("installed", h.installed),
            ("last boot", h.last_boot),
        );
        let released = Timestamp::from_unix_seconds(h.os.released.midnight_utc())
            .unwrap_or(Timestamp::UNIX_EPOCH);
        order(
            sink,
            Error,
            at("os.released"),
            ("OS released", released),
            ("installed", h.installed),
        );
        if let Some(s) = sites.get(h.site.as_str()) {
            order(
                sink,
                Warning,
                at("installed"),
                ("site opened", s.opened),
                ("installed", h.installed),
            );
        }
        if let Some(p) = &h.patch {
            clock.future(sink, at("patch.installed"), p.installed);
            order(
                sink,
                Error,
                at("patch.installed"),
                ("installed", h.installed),
                ("patched", p.installed),
            );
            let rel = Timestamp::from_unix_seconds(p.released.midnight_utc())
                .unwrap_or(Timestamp::UNIX_EPOCH);
            order(
                sink,
                Error,
                at("patch.released"),
                ("patch released", rel),
                ("patched", p.installed),
            );
            order(
                sink,
                Warning,
                at("patch.installed"),
                ("patched", p.installed),
                ("last boot", h.last_boot),
            );
        }
        for a in &h.applications {
            clock.future(sink, at("applications"), a.installed);
            order(
                sink,
                Error,
                at("applications"),
                ("host installed", h.installed),
                ("application installed", a.installed),
            );
            let rel = Timestamp::from_unix_seconds(a.released.midnight_utc())
                .unwrap_or(Timestamp::UNIX_EPOCH);
            order(
                sink,
                Error,
                at("applications"),
                ("application released", rel),
                ("application installed", a.installed),
            );
        }
    }
    let certs: BTreeMap<&str, &crate::model::Certificate> =
        w.certificates.iter().map(|c| (c.id.as_str(), c)).collect();
    let mut has_successor = std::collections::BTreeSet::new();
    for c in &w.certificates {
        if let Some(p) = &c.predecessor {
            has_successor.insert(p.as_str());
        }
    }
    for c in &w.certificates {
        let at = |f: &str| path("certificates", &c.id, f);
        clock.future(sink, at("not_before"), c.not_before);
        if c.not_after <= c.not_before {
            sink.error(
                Rule::DateOrder,
                at("not_after"),
                format!("valid from {} to {}", c.not_before, c.not_after),
            );
        }
        if let Some(h) = hosts.get(c.host.as_str()) {
            let severity = if c.issuer == Issuer::SelfSigned {
                Error
            } else {
                Warning
            };
            order(
                sink,
                severity,
                at("not_before"),
                ("host installed", h.installed),
                ("valid from", c.not_before),
            );
        }
        if let Issuer::InternalCa { ca } = &c.issuer
            && let Some(ca) = certs.get(ca.as_str())
        {
            order(
                sink,
                Error,
                at("not_before"),
                ("CA valid from", ca.not_before),
                ("valid from", c.not_before),
            );
            order(
                sink,
                Error,
                at("not_after"),
                ("valid until", c.not_after),
                ("CA valid until", ca.not_after),
            );
        }
        if let Some(p) = c.predecessor.as_ref().and_then(|p| certs.get(p.as_str())) {
            order(
                sink,
                Error,
                at("not_before"),
                ("predecessor valid from", p.not_before),
                ("valid from", c.not_before),
            );
            if c.not_before > p.not_after {
                sink.warn(
                    Rule::CertificateChain,
                    at("not_before"),
                    format!(
                        "renewed {} after the predecessor expired {}",
                        c.not_before, p.not_after
                    ),
                );
            }
        }
        if !has_successor.contains(c.id.as_str())
            && c.renew_before_days > 0
            && c.not_after.unix_seconds() < clock.now
        {
            sink.warn(
                Rule::CertificateChain,
                at("not_after"),
                format!("expired {} and never renewed", c.not_after),
            );
        }
    }
    for a in &w.admin_relations {
        let at = path("admin_relations", &a.id, "since");
        clock.future(sink, at.clone(), a.since);
        if let Some(h) = hosts.get(a.host.as_str()) {
            order(
                sink,
                Error,
                at.clone(),
                ("host installed", h.installed),
                ("administered since", a.since),
            );
        }
        if let Some(p) = people.get(a.person.as_str()) {
            order(
                sink,
                Error,
                at,
                ("hired", p.hired),
                ("administered since", a.since),
            );
        }
    }

    let c = &w.content;
    let mailboxes: BTreeMap<&str, &crate::model::Mailbox> =
        c.mailboxes.iter().map(|m| (m.id.as_str(), m)).collect();
    for m in &c.mailboxes {
        let at = path("mailboxes", &m.id, "created");
        clock.future(sink, at.clone(), m.created);
        if let Some(p) = people.get(m.owner.as_str()) {
            order(
                sink,
                Error,
                at.clone(),
                ("account created", p.account_created),
                ("mailbox created", m.created),
            );
        }
        if let Some(h) = hosts.get(m.host.as_str()) {
            order(
                sink,
                Error,
                at,
                ("mail server installed", h.installed),
                ("mailbox created", m.created),
            );
        }
    }
    let threads: BTreeMap<&str, &crate::model::MailThread> =
        c.threads.iter().map(|t| (t.id.as_str(), t)).collect();
    let messages: BTreeMap<&str, &crate::model::MailMessage> =
        c.messages.iter().map(|m| (m.id.as_str(), m)).collect();
    for t in &c.threads {
        clock.future(sink, path("threads", &t.id, "started"), t.started);
    }
    for m in &c.messages {
        let at = |f: &str| path("messages", &m.id, f);
        clock.future(sink, at("sent"), m.sent);
        if let Some(t) = threads.get(m.thread.as_str()) {
            order(
                sink,
                Error,
                at("sent"),
                ("thread started", t.started),
                ("sent", m.sent),
            );
        }
        if let Some(r) = m
            .in_reply_to
            .as_ref()
            .and_then(|r| messages.get(r.as_str()))
        {
            order(
                sink,
                Error,
                at("sent"),
                ("replied-to message sent", r.sent),
                ("sent", m.sent),
            );
        }
        if let MailParty::Person(id) = &m.from
            && let Some(p) = people.get(id.as_str())
        {
            order(
                sink,
                Error,
                at("sent"),
                ("sender hired", p.hired),
                ("sent", m.sent),
            );
            if let Some(left) = p.left
                && m.sent >= left
            {
                sink.error(
                    Rule::DisabledActivity,
                    at("sent"),
                    format!("sent {} after the sender left {left}", m.sent),
                );
            }
        }
        for d in &m.deliveries {
            if let Some(b) = mailboxes.get(d.mailbox.as_str()) {
                order(
                    sink,
                    Error,
                    at("deliveries"),
                    ("mailbox created", b.created),
                    ("delivered", m.sent),
                );
            }
            if d.folder == FolderKind::Sent
                && !matches!(&m.from, MailParty::Person(p) if mailboxes.get(d.mailbox.as_str()).is_some_and(|b| &b.owner == p))
            {
                sink.error(
                    Rule::DanglingReference,
                    at("deliveries"),
                    "a sent-items copy belongs to someone other than the sender",
                );
            }
        }
    }
    for t in &c.file_trees {
        let installed = hosts.get(t.host.as_str()).map(|h| h.installed);
        for e in &t.entries {
            let at = path("file_trees", &t.id, &format!("entries[{}]", e.path));
            clock.future(sink, at.clone(), e.modified);
            order(
                sink,
                Error,
                at.clone(),
                ("created", e.created),
                ("modified", e.modified),
            );
            if let Some(i) = installed {
                order(
                    sink,
                    Warning,
                    at.clone(),
                    ("file server installed", i),
                    ("created", e.created),
                );
            }
            if let Some(p) = e.owner.as_ref().and_then(|o| people.get(o.as_str())) {
                order(
                    sink,
                    Error,
                    at,
                    ("owner account created", p.account_created),
                    ("created", e.created),
                );
            }
        }
    }
    for s in &c.cms_sites {
        let registered: BTreeMap<&str, Timestamp> = s
            .users
            .iter()
            .map(|u| (u.login.as_str(), u.registered))
            .collect();
        for u in &s.users {
            clock.future(sink, path("cms_sites", &s.id, "users"), u.registered);
        }
        for p in &s.posts {
            let at = path("cms_sites", &s.id, &format!("posts[{}]", p.number));
            clock.future(sink, at.clone(), p.modified);
            order(
                sink,
                Error,
                at.clone(),
                ("published", p.published),
                ("modified", p.modified),
            );
            if let Some(r) = registered.get(p.author.as_str()) {
                order(
                    sink,
                    Warning,
                    at.clone(),
                    ("author registered", *r),
                    ("published", p.published),
                );
            }
            for k in &p.comments {
                clock.future(sink, at.clone(), k.date);
                order(
                    sink,
                    Error,
                    at.clone(),
                    ("published", p.published),
                    ("commented", k.date),
                );
            }
        }
        for pl in &s.plugins {
            clock.future(sink, path("cms_sites", &s.id, "plugins"), pl.updated);
        }
    }
    for d in &c.device_configs {
        let installed = hosts.get(d.host.as_str()).map(|h| h.installed);
        let at = |f: &str| path("device_configs", &d.id, f);
        for p in d.policies.iter().chain(&d.policies6) {
            clock.future(sink, at("policies"), p.created);
            if let Some(i) = installed {
                order(
                    sink,
                    Error,
                    at(&format!("policies[{}]", p.number)),
                    ("device installed", i),
                    ("policy created", p.created),
                );
            }
            if let Some(by) = p.created_by.as_ref().and_then(|b| people.get(b.as_str())) {
                order(
                    sink,
                    Warning,
                    at(&format!("policies[{}]", p.number)),
                    ("author hired", by.hired),
                    ("policy created", p.created),
                );
            }
        }
        for u in &d.vpn_users {
            clock.future(sink, at("vpn_users"), u.created);
            if let Some(p) = u.person.as_ref().and_then(|p| people.get(p.as_str())) {
                order(
                    sink,
                    Error,
                    at(&format!("vpn_users[{}]", u.name)),
                    ("account created", p.account_created),
                    ("VPN user created", u.created),
                );
            }
        }
        for a in &d.admins {
            clock.future(sink, at("admins"), a.created);
            if let Some(i) = installed {
                order(
                    sink,
                    Error,
                    at(&format!("admins[{}]", a.name)),
                    ("device installed", i),
                    ("admin created", a.created),
                );
            }
        }
    }
    for s in &c.shells {
        for f in &s.files {
            let at = path("shells", &s.id, &format!("files[{}:{}]", f.account, f.path));
            clock.future(sink, at.clone(), f.created);
            if let Some(h) = hosts.get(s.host.as_str()) {
                order(
                    sink,
                    Error,
                    at,
                    ("host installed", h.installed),
                    ("file created", f.created),
                );
            }
        }
        for p in &s.processes {
            let at = path("shells", &s.id, &format!("processes[{}]", p.pid));
            clock.future(sink, at.clone(), p.started);
            if let Some(h) = hosts.get(s.host.as_str()) {
                order(
                    sink,
                    Error,
                    at,
                    ("last boot", h.last_boot),
                    ("process started", p.started),
                );
            }
        }
    }
    let streams: BTreeMap<&str, &crate::model::LogStream> =
        c.log_streams.iter().map(|l| (l.id.as_str(), l)).collect();
    for s in &c.log_segments {
        let at = |f: &str| path("log_segments", &s.id, f);
        clock.future(sink, at("end"), s.end);
        order(sink, Error, at("end"), ("start", s.start), ("end", s.end));
        if let Some(h) = streams
            .get(s.stream.as_str())
            .and_then(|l| hosts.get(l.host.as_str()))
        {
            order(
                sink,
                Error,
                at("start"),
                ("host installed", h.installed),
                ("log start", s.start),
            );
        }
        for e in &s.entries {
            if e.at < s.start || e.at > s.end {
                sink.error(
                    Rule::DateOrder,
                    at("entries"),
                    format!("entry at {} outside the segment", e.at),
                );
            }
        }
    }
    for s in &w.tokens.slots {
        clock.future(sink, path("tokens.slots", &s.id, "created"), s.created);
    }
}
