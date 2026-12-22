//! Content rules: placeholders, deny lists, non-fictional domains, token markers, imported
//! content and implausible distributions.

use std::collections::{BTreeMap, BTreeSet};

use super::{CheckOptions, Rule, Sink, path, within};
use crate::model::{EntryKind, MailParty, ReviewState, World, for_each_text};
use crate::text::normalise_for_match;

/// Removes well-formed token markers (`{{token:slot-…}}`) so they do not count as template
/// residue; returns the stripped text and the slot identifiers found.
fn strip_markers(text: &str) -> (String, Vec<String>) {
    let mut out = String::with_capacity(text.len());
    let mut slots = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("{{token:") {
        out.push_str(&rest[..start]);
        let tail = &rest[start + 8..];
        match tail.find("}}") {
            Some(end) if end <= 32 => {
                slots.push(tail[..end].to_owned());
                rest = &tail[end + 2..];
            }
            _ => {
                out.push_str("{{token:");
                rest = tail;
            }
        }
    }
    out.push_str(rest);
    (out, slots)
}

/// Normalised phrases, indexed by their word count, for n-gram lookup.
struct PhraseSet {
    by_len: BTreeMap<usize, BTreeSet<String>>,
}

impl PhraseSet {
    fn new<'a>(phrases: impl Iterator<Item = &'a String>) -> Self {
        let mut by_len: BTreeMap<usize, BTreeSet<String>> = BTreeMap::new();
        for p in phrases {
            let norm = normalise_for_match(p);
            let words: Vec<&str> = norm.split_whitespace().collect();
            if words.is_empty() || words.len() > 12 {
                continue;
            }
            by_len
                .entry(words.len())
                .or_default()
                .insert(words.join(" "));
        }
        Self { by_len }
    }

    fn is_empty(&self) -> bool {
        self.by_len.is_empty()
    }

    /// The first phrase occurring in `text` as whole words.
    fn find(&self, text: &str) -> Option<String> {
        if self.by_len.is_empty() {
            return None;
        }
        let norm = normalise_for_match(text);
        let words: Vec<&str> = norm.split_whitespace().collect();
        for (&n, set) in &self.by_len {
            if n > words.len() {
                break;
            }
            for window in words.windows(n) {
                let candidate = window.join(" ");
                if set.contains(&candidate) {
                    return Some(candidate);
                }
            }
        }
        None
    }
}

/// Splits `text` around the reserved example suffixes that end its dotted names
/// (`db01.corp.example`, `shop.test`, `example.com`; `suffixes` from `reserved.yaml`).
///
/// Those labels are the fiction mechanism the crate is documented to use, and that the
/// `NonFictionalDomain` rule requires when the operator supplies no domain: they are part of
/// a name, not words of the text, so a placeholder phrase must not be formed with them
/// (`HostName db01.corp.example` then `User alice` is not "example user"). Only the suffix is
/// cut out: the rest of the name stays in its segment (`john.doe@corp.example` still reads
/// "john doe"), and a bare word (`for example user`) is not a name and stays as it is.
fn split_reserved_suffixes<'t>(text: &'t str, suffixes: &[String]) -> Vec<&'t str> {
    let is_name_byte = |b: u8| b.is_ascii_alphanumeric() || b == b'.' || b == b'-';
    let bytes = text.as_bytes();
    let mut segments = Vec::new();
    let mut seg_start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if !bytes.get(i).copied().is_some_and(is_name_byte) {
            i += 1;
            continue;
        }
        let run_start = i;
        while bytes.get(i).copied().is_some_and(is_name_byte) {
            i += 1;
        }
        // The run is ASCII, so every index inside it is a character boundary.
        let Some(run) = text.get(run_start..i) else {
            continue;
        };
        let trimmed_start = run
            .len()
            .saturating_sub(run.trim_start_matches(['.', '-']).len());
        let name = run.trim_matches(['.', '-']);
        if !name.contains('.') {
            continue;
        }
        let longest = suffixes
            .iter()
            .map(|s| s.trim_end_matches('.'))
            .filter(|s| !s.is_empty() && super::within(name, s))
            .map(str::len)
            .max();
        if let Some(len) = longest {
            let name_start = run_start + trimmed_start;
            let cut = name_start + name.len().saturating_sub(len);
            if let Some(before) = text.get(seg_start..cut) {
                segments.push(before);
            }
            seg_start = name_start + name.len();
        }
    }
    if let Some(rest) = text.get(seg_start..) {
        segments.push(rest);
    }
    segments
}

fn domain_of(s: &str) -> Option<&str> {
    let s = s.trim();
    let host = if let Some((_, d)) = s.rsplit_once('@') {
        d
    } else if let Some(rest) = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
    {
        rest.split(['/', ':', '?', '#']).next().unwrap_or(rest)
    } else {
        s
    };
    let host = host.trim_end_matches('.');
    host.contains('.').then_some(host)
}

pub(super) fn check(w: &World, options: &CheckOptions, sink: &mut Sink) {
    let slot_ids: BTreeSet<&str> = w.tokens.slots.iter().map(|s| s.id.as_str()).collect();
    let placeholders = PhraseSet::new(options.placeholder_phrases.iter());
    let deny = PhraseSet::new(
        options
            .deny
            .organisations
            .iter()
            .chain(&options.deny.people)
            .chain(&options.deny.words),
    );

    // Names that are not free text but still must not betray anything.
    let mut names: Vec<(String, &str)> = vec![
        ("organisation.name".into(), w.organisation.name.as_str()),
        (
            "organisation.short_name".into(),
            w.organisation.short_name.as_str(),
        ),
    ];
    for p in &w.partners {
        names.push((path("partners", &p.id, "name"), p.name.as_str()));
        for c in &p.contacts {
            names.push((path("partners", &p.id, "contacts"), c.name.as_str()));
        }
    }
    for p in &w.people {
        names.push((
            path("people", &p.id, "display_name"),
            p.display_name.as_str(),
        ));
    }
    for d in &w.departments {
        names.push((path("departments", &d.id, "name"), d.name.as_str()));
    }
    for (at, text) in &names {
        if let Some(p) = placeholders.find(text) {
            sink.error(
                Rule::Placeholder,
                at.clone(),
                format!("placeholder `{p}` in `{text}`"),
            );
        }
        if let Some(p) = deny.find(text) {
            sink.error(
                Rule::DenyListed,
                at.clone(),
                format!("deny-listed `{p}` in `{text}`"),
            );
        }
    }

    // Free text. A planted secret is random: what looks like template syntax inside one is
    // the secret's, not a template's.
    let secrets: Vec<&str> = w
        .tokens
        .placements
        .iter()
        .map(|p| p.value.as_str())
        .filter(|v| !v.is_empty())
        .collect();
    for_each_text(w, |collection, entity, field, text| {
        let at = path(collection, entity, field);
        let (stripped, slots) = strip_markers(text);
        for s in &slots {
            if !slot_ids.contains(s.as_str()) {
                sink.error(
                    Rule::TokenMarkerDangling,
                    at.clone(),
                    format!("marker for unknown slot `{s}`"),
                );
            }
        }
        for seq in &options.placeholder_sequences {
            let residue = |t: &str| !seq.is_empty() && t.contains(seq.as_str());
            if residue(&stripped)
                && residue(&secrets.iter().fold(stripped.clone(), |t, v| {
                    if t.contains(v) { t.replace(v, " ") } else { t }
                }))
            {
                sink.error(
                    Rule::Placeholder,
                    at.clone(),
                    format!("template residue `{seq}`"),
                );
            }
        }
        if !placeholders.is_empty()
            && let Some(p) = split_reserved_suffixes(&stripped, &options.example_suffixes)
                .into_iter()
                .find_map(|segment| placeholders.find(segment))
        {
            sink.error(Rule::Placeholder, at.clone(), format!("placeholder `{p}`"));
        }
        if let Some(p) = deny.find(&stripped) {
            sink.error(Rule::DenyListed, at.clone(), format!("deny-listed `{p}`"));
        }
    });

    // Tokens without placement.
    let filled: BTreeSet<&str> = w
        .tokens
        .placements
        .iter()
        .map(|p| p.slot.as_str())
        .collect();
    for s in w
        .tokens
        .slots
        .iter()
        .filter(|s| !filled.contains(s.id.as_str()))
    {
        let at = path("tokens.slots", &s.id, "");
        let msg = format!("slot `{}` ({:?}) has no token", s.id, s.kind);
        if options.require_tokens_filled {
            sink.error(Rule::TokenUnfilled, at, msg);
        } else {
            sink.warn(Rule::TokenUnfilled, at, msg);
        }
    }

    // Imported content.
    for i in &w.imported {
        let at = |f: &str| path("imported", &i.id, f);
        if crate::imported::text_hash(&i.text) != i.sha256 {
            sink.error(
                Rule::ImportedHashMismatch,
                at("sha256"),
                "the text does not match its recorded hash",
            );
        }
        if i.applied_to.is_some() && i.review.state != ReviewState::Approved {
            sink.error(
                Rule::ImportedUnreviewed,
                at("review"),
                format!("applied while {:?}", i.review.state),
            );
        }
    }

    // Domains: operator-supplied or reserved for examples, never deny-listed.
    let spec = &w.meta.spec;
    let operator: Vec<&str> = spec
        .domains
        .iter()
        .chain(&spec.external_domains)
        .map(String::as_str)
        .collect();
    let fictional = |d: &str, internal: bool| {
        operator.iter().any(|o| within(d, o))
            || options.example_suffixes.iter().any(|s| within(d, s))
            || (internal && options.internal_suffixes.iter().any(|s| within(d, s)))
    };
    let mut domains: Vec<(String, String, bool)> = vec![
        ("domains.public".into(), w.domains.public.clone(), false),
        ("domains.mail".into(), w.domains.mail.clone(), false),
        ("domains.internal".into(), w.domains.internal.clone(), true),
        ("domains.forest".into(), w.domains.forest.clone(), true),
    ];
    for s in &w.domains.subdomains {
        domains.push((
            path("domains.subdomains", &s.name, ""),
            s.name.clone(),
            false,
        ));
    }
    for p in &w.partners {
        domains.push((path("partners", &p.id, "domain"), p.domain.clone(), false));
        for c in &p.contacts {
            domains.push((
                path("partners", &p.id, "contacts"),
                c.address.clone(),
                false,
            ));
        }
    }
    for p in &w.people {
        domains.push((path("people", &p.id, "email"), p.email.clone(), false));
        domains.push((path("people", &p.id, "upn"), p.upn.clone(), true));
    }
    for h in &w.hosts {
        domains.push((path("hosts", &h.id, "fqdn"), h.fqdn.clone(), true));
        for n in &h.public_names {
            domains.push((path("hosts", &h.id, "public_names"), n.clone(), false));
        }
    }
    for c in &w.certificates {
        for n in std::iter::once(&c.subject_cn).chain(&c.subject_alt_names) {
            if crate::check::is_dns_name(n) {
                domains.push((path("certificates", &c.id, "subject"), n.clone(), true));
            }
        }
    }
    for m in &w.content.messages {
        for p in std::iter::once(&m.from).chain(&m.to).chain(&m.cc) {
            if let MailParty::External { address, .. } = p
                && !address.starts_with("{{token:")
            {
                domains.push((path("messages", &m.id, "parties"), address.clone(), false));
            }
        }
    }
    for s in &w.content.cms_sites {
        domains.push((
            path("cms_sites", &s.id, "base_url"),
            s.base_url.clone(),
            false,
        ));
        for p in &s.posts {
            for k in &p.comments {
                domains.push((
                    path("cms_sites", &s.id, "comments"),
                    k.author_email.clone(),
                    false,
                ));
            }
        }
    }
    let mut checked = BTreeSet::new();
    for (at, value, internal) in &domains {
        let Some(d) = domain_of(value) else {
            continue;
        };
        let d = d.to_ascii_lowercase();
        for deny in &options.deny.domains {
            if within(&d, deny) {
                sink.error(
                    Rule::DenyListed,
                    at.clone(),
                    format!("`{d}` is under the deny-listed `{deny}`"),
                );
            }
        }
        if !checked.insert((d.clone(), *internal)) {
            continue;
        }
        if !fictional(&d, *internal) {
            sink.error(
                Rule::NonFictionalDomain,
                at.clone(),
                format!("`{d}` is neither operator-supplied nor under a reserved example name"),
            );
        }
    }

    distributions(w, sink);
}

fn distributions(w: &World, sink: &mut Sink) {
    // Hire dates piled on one day.
    let mut by_day: BTreeMap<i64, usize> = BTreeMap::new();
    for p in &w.people {
        *by_day
            .entry(p.hired.unix_seconds().div_euclid(86_400))
            .or_insert(0) += 1;
    }
    let n = w.people.len();
    if n >= 20
        && let Some((&day, &count)) = by_day.iter().max_by_key(|(_, c)| **c)
        && count * 5 > n
    {
        sink.warn(
            Rule::ImplausibleDistribution,
            "people.hired",
            format!("{count} of {n} people hired on the same day ({day})"),
        );
    }
    // Identical message instants.
    let mut instants: BTreeMap<i64, usize> = BTreeMap::new();
    for m in &w.content.messages {
        *instants.entry(m.sent.unix_seconds()).or_insert(0) += 1;
    }
    let total = w.content.messages.len();
    if total >= 20 && instants.values().any(|&c| c * 10 > total) {
        sink.warn(
            Rule::ImplausibleDistribution,
            "messages.sent",
            "many messages share one instant",
        );
    }
    // Mail outside working time.
    let cal = &w.organisation.calendar;
    let internal: Vec<_> = w
        .content
        .messages
        .iter()
        .filter(|m| matches!(m.from, MailParty::Person(_)))
        .collect();
    let off = internal
        .iter()
        .filter(|m| !cal.is_working_time(m.sent.unix_seconds()))
        .count();
    if internal.len() >= 20 && off * 10 > internal.len() * 4 {
        sink.warn(
            Rule::ImplausibleDistribution,
            "messages.sent",
            format!(
                "{off} of {} internal messages sent outside working hours",
                internal.len()
            ),
        );
    }
    // Uniform file sizes.
    let sizes: Vec<u64> = w
        .content
        .file_trees
        .iter()
        .flat_map(|t| t.entries.iter())
        .filter(|e| e.kind == EntryKind::File && e.text.is_none())
        .map(|e| e.size)
        .collect();
    if sizes.len() >= 20 && sizes.iter().all(|s| Some(s) == sizes.first()) {
        sink.warn(
            Rule::ImplausibleDistribution,
            "file_trees.entries.size",
            "every file has the same size",
        );
    }
    // Servers installed on one day.
    let mut installs: BTreeMap<i64, usize> = BTreeMap::new();
    let servers: Vec<_> = w
        .hosts
        .iter()
        .filter(|h| h.role != crate::model::HostRole::Workstation)
        .collect();
    for h in &servers {
        *installs
            .entry(h.installed.unix_seconds().div_euclid(86_400))
            .or_insert(0) += 1;
    }
    if servers.len() >= 10 && installs.values().any(|&c| c * 2 > servers.len()) {
        sink.warn(
            Rule::ImplausibleDistribution,
            "hosts.installed",
            "most servers were installed the same day",
        );
    }
}
