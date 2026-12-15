//! The world rules the API enforces itself, whatever the builder adapter does: every domain is
//! fictional (reserved for documentation and testing, or registered by the organisation for
//! deception), nothing matches the operator's deny lists (real organisations, people, domains,
//! words), and address plans stay inside private or documentation space.
//!
//! The rules run over the world definition and over every persona that claims the world, so a
//! persona cannot bring a real name or domain into a fictional organisation.

use std::net::Ipv4Addr;

use rsh_core::persona::Persona;

use super::model::{WorldDefinition, WorldFinding, WorldSeverity};
use super::ports::WorldPolicy;

/// Lower case with Latin accents removed (`É` → `e`, `ß` → `ss`).
pub fn fold(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars().flat_map(char::to_lowercase) {
        let mapped: &str = match c {
            'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' | 'ă' | 'ą' => "a",
            'æ' => "ae",
            'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => "c",
            'ď' | 'đ' => "d",
            'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => "e",
            'ĝ' | 'ğ' | 'ġ' | 'ģ' => "g",
            'ĥ' | 'ħ' => "h",
            'ì' | 'í' | 'î' | 'ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' => "i",
            'ĵ' => "j",
            'ķ' => "k",
            'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' => "l",
            'ñ' | 'ń' | 'ņ' | 'ň' => "n",
            'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' | 'ŏ' | 'ő' => "o",
            'œ' => "oe",
            'ŕ' | 'ŗ' | 'ř' => "r",
            'ś' | 'ŝ' | 'ş' | 'š' => "s",
            'ß' => "ss",
            'ţ' | 'ť' | 'ŧ' => "t",
            'ù' | 'ú' | 'û' | 'ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' => "u",
            'ŵ' => "w",
            'ý' | 'ÿ' | 'ŷ' => "y",
            'ź' | 'ż' | 'ž' => "z",
            _ => {
                out.push(c);
                continue;
            }
        };
        out.push_str(mapped);
    }
    out
}

/// Folded words of `s` (runs of letters and digits).
pub fn words(s: &str) -> Vec<String> {
    fold(s)
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_owned)
        .collect()
}

/// True when `phrase` occurs in `text` as whole consecutive words.
pub fn contains_phrase(text: &[String], phrase: &[String]) -> bool {
    !phrase.is_empty()
        && phrase.len() <= text.len()
        && text.windows(phrase.len()).any(|w| w == phrase)
}

/// A domain name in canonical form (lower case, no trailing dot), or `None` when malformed.
pub fn normalize_domain(d: &str) -> Option<String> {
    let d = d.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty() || d.len() > 253 {
        return None;
    }
    let ok = d.split('.').all(|l| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    });
    ok.then_some(d)
}

/// True when `domain` is `suffix` or a name under it (label boundary).
pub fn under(domain: &str, suffix: &str) -> bool {
    let suffix = suffix.trim_start_matches('.');
    domain == suffix
        || domain
            .strip_suffix(suffix)
            .is_some_and(|head| head.ends_with('.'))
}

/// Parses an IPv4 network `a.b.c.d/n`.
pub fn parse_cidr(s: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip, len) = s.trim().split_once('/')?;
    let ip: Ipv4Addr = ip.parse().ok()?;
    let len: u8 = len.parse().ok()?;
    (len <= 32).then_some((ip, len))
}

fn mask(len: u8) -> u32 {
    if len == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(len))
    }
}

/// True when the network `(ip, len)` lies inside `(outer, outer_len)`.
pub fn inside(ip: Ipv4Addr, len: u8, outer: Ipv4Addr, outer_len: u8) -> bool {
    len >= outer_len && (u32::from(ip) & mask(outer_len)) == (u32::from(outer) & mask(outer_len))
}

const PRIVATE: [(Ipv4Addr, u8); 3] = [
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
];

/// RFC 5737 documentation networks.
const DOCUMENTATION: [(Ipv4Addr, u8); 3] = [
    (Ipv4Addr::new(192, 0, 2, 0), 24),
    (Ipv4Addr::new(198, 51, 100, 0), 24),
    (Ipv4Addr::new(203, 0, 113, 0), 24),
];

fn in_any(ip: Ipv4Addr, len: u8, set: &[(Ipv4Addr, u8)]) -> bool {
    set.iter().any(|(o, l)| inside(ip, len, *o, *l))
}

/// The rule engine: one policy, findings accumulated with a cap.
pub struct Rules<'a> {
    policy: &'a WorldPolicy,
    deny_phrases: Vec<(String, Vec<String>)>,
    deny_domains: Vec<String>,
    /// Findings so far.
    pub findings: Vec<WorldFinding>,
    max: usize,
    /// More findings than `max` were produced.
    pub truncated: bool,
}

impl<'a> Rules<'a> {
    /// Rules of `policy`, keeping at most `max` findings.
    pub fn new(policy: &'a WorldPolicy, max: usize) -> Self {
        let d = &policy.deny;
        let deny_phrases = d
            .organisations
            .iter()
            .map(|e| ("organisation", e))
            .chain(d.people.iter().map(|e| ("person", e)))
            .chain(d.words.iter().map(|e| ("word", e)))
            .map(|(k, e)| (k.to_owned(), words(e)))
            .filter(|(_, w)| !w.is_empty())
            .collect();
        let deny_domains = d
            .domains
            .iter()
            .filter_map(|x| normalize_domain(x))
            .collect();
        Self {
            policy,
            deny_phrases,
            deny_domains,
            findings: Vec::new(),
            max,
            truncated: false,
        }
    }

    /// Records a finding.
    pub fn push(&mut self, rule: &str, severity: WorldSeverity, path: String, message: String) {
        if self.findings.len() >= self.max {
            self.truncated = true;
            return;
        }
        if self
            .findings
            .iter()
            .any(|f| f.rule == rule && f.path == path)
        {
            return;
        }
        self.findings.push(WorldFinding {
            rule: rule.to_owned(),
            severity,
            path,
            message: crate::error::clip(&message, 300),
        });
    }

    /// Free text: nothing deny-listed.
    pub fn text(&mut self, path: &str, value: &str) {
        if value.is_empty() {
            return;
        }
        let w = words(value);
        let hit = self
            .deny_phrases
            .iter()
            .find(|(_, p)| contains_phrase(&w, p))
            .map(|(k, _)| k.clone());
        if let Some(kind) = hit {
            self.push(
                "deny_listed",
                WorldSeverity::Error,
                path.to_owned(),
                format!("matches the {kind} deny list"),
            );
        }
        // Domain-shaped tokens inside free text are checked as domains too.
        for token in value.split(|c: char| {
            c.is_whitespace() || matches!(c, ',' | ';' | '<' | '>' | '(' | ')' | '"' | '\'')
        }) {
            let t = token.rsplit('@').next().unwrap_or(token);
            if !t.contains('.') || t.parse::<std::net::IpAddr>().is_ok() {
                continue;
            }
            // `e.g.`, `v1.2` and initials are not names; a domain ends in a label of letters.
            if let Some(d) = normalize_domain(t)
                && d.contains('.')
                && d.rsplit('.').next().is_some_and(|tld| {
                    tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic())
                })
            {
                self.domain_value(path, &d);
            }
        }
    }

    fn fictional(&self, d: &str) -> bool {
        self.policy
            .reserved_suffixes
            .iter()
            .any(|s| under(d, &s.to_ascii_lowercase()))
            || self
                .policy
                .registered_fictional_domains
                .iter()
                .any(|s| under(d, &s.to_ascii_lowercase()))
    }

    fn domain_value(&mut self, path: &str, d: &str) {
        if self.deny_domains.iter().any(|x| under(d, x)) {
            self.push(
                "deny_listed",
                WorldSeverity::Error,
                path.to_owned(),
                format!("`{d}` is on the domain deny list"),
            );
        } else if !d.contains('.') {
            // Single-label names (`corp`, `localhost`) resolve nowhere public.
        } else if !self.fictional(d) {
            self.push(
                "non_fictional_domain",
                WorldSeverity::Error,
                path.to_owned(),
                format!(
                    "`{d}` is neither under a reserved name nor a domain registered for deception"
                ),
            );
        }
    }

    /// A domain name: syntactically valid, fictional, not deny-listed.
    pub fn domain(&mut self, path: &str, value: &str) {
        match normalize_domain(value) {
            Some(d) => self.domain_value(path, &d),
            None => self.push(
                "invalid_domain",
                WorldSeverity::Error,
                path.to_owned(),
                "not a domain name".to_owned(),
            ),
        }
    }

    /// The definition of a world.
    pub fn world(&mut self, w: &WorldDefinition) {
        self.text("organisation_name", &w.organisation_name);
        self.text("slug", &w.slug.replace('-', " "));
        if let Some(n) = &w.notes {
            self.text("notes", n);
        }
        if let Some(ca) = &w.public_ca {
            self.text("public_ca", ca);
        }
        let mut seen = std::collections::BTreeSet::new();
        for (list, items) in [
            ("domains", &w.domains),
            ("external_domains", &w.external_domains),
        ] {
            for (i, d) in items.iter().enumerate() {
                let path = format!("{list}.{i}");
                self.domain(&path, d);
                if let Some(n) = normalize_domain(d)
                    && !seen.insert(n.clone())
                {
                    self.push(
                        "duplicate_name",
                        WorldSeverity::Warning,
                        path,
                        format!("`{n}` is listed twice"),
                    );
                }
            }
        }
        for (i, p) in w.products.iter().enumerate() {
            self.text(&format!("products.{i}.product"), &p.product);
        }
        for (i, r) in w.public_ranges.iter().enumerate() {
            let path = format!("public_ranges.{i}");
            match parse_cidr(r) {
                Some((ip, len)) if in_any(ip, len, &PRIVATE) => self.push(
                    "reserved_range",
                    WorldSeverity::Error,
                    path,
                    format!("{r} is private address space, not a public range"),
                ),
                Some((ip, len)) if in_any(ip, len, &DOCUMENTATION) => self.push(
                    "documentation_range",
                    WorldSeverity::Warning,
                    path,
                    format!("{r} is a documentation range (RFC 5737): fine for a lab, visible to an attacker"),
                ),
                Some(_) => {}
                None => self.push(
                    "invalid_range",
                    WorldSeverity::Error,
                    path,
                    "not an IPv4 network `a.b.c.d/n`".to_owned(),
                ),
            }
        }
        if let Some(s) = &w.private_supernet {
            match parse_cidr(s) {
                Some((ip, len)) if in_any(ip, len, &PRIVATE) => {}
                _ => self.push(
                    "private_supernet",
                    WorldSeverity::Error,
                    "private_supernet".to_owned(),
                    format!("{s} is not inside 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16"),
                ),
            }
        }
    }

    /// A persona claiming the world: names and domains it shows an attacker.
    pub fn persona(&mut self, key: &str, p: &Persona) {
        let at = |s: &str| format!("personas[{key}].{s}");
        if let Some(w) = &p.world
            && let Some(o) = &w.organisation
        {
            self.text(&at("world.organisation"), o);
        }
        if let Some(f) = &p.host.fqdn {
            self.domain(&at("host.fqdn"), f);
        }
        if let Some(d) = &p.host.dns_domain {
            self.domain(&at("host.dns_domain"), d);
        }
        if let Some(f) = &p.host.forest {
            self.domain(&at("host.forest"), f);
        }
        self.text(&at("host.hostname"), &p.host.hostname);
        for (i, a) in p.accounts.iter().enumerate() {
            if let Some(n) = &a.display_name {
                self.text(&at(&format!("accounts.{i}.display_name")), n);
            }
            self.text(
                &at(&format!("accounts.{i}.username")),
                &a.username.replace(['.', '_'], " "),
            );
            if let Some(e) = &a.email {
                match e.rsplit_once('@') {
                    Some((local, domain)) => {
                        self.text(
                            &at(&format!("accounts.{i}.email")),
                            &local.replace(['.', '_', '-'], " "),
                        );
                        self.domain(&at(&format!("accounts.{i}.email")), domain);
                    }
                    None => self.push(
                        "invalid_email",
                        WorldSeverity::Warning,
                        at(&format!("accounts.{i}.email")),
                        "not an address".to_owned(),
                    ),
                }
            }
        }
        for (i, c) in p.certificates.iter().enumerate() {
            let names = std::iter::once(&c.subject_cn).chain(c.subject_alt_names.iter());
            for (j, n) in names.enumerate() {
                let path = at(&format!("certificates.{i}.names.{j}"));
                let n = n.trim().trim_start_matches("*.");
                if n.contains('.') && n.parse::<std::net::IpAddr>().is_err() {
                    self.domain(&path, n);
                } else {
                    self.text(&path, n);
                }
            }
            if let Some(issuer) = &c.issuer_cn {
                self.text(&at(&format!("certificates.{i}.issuer_cn")), issuer);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folding_and_phrases() {
        assert_eq!(fold("Société Générale ß"), "societe generale ss");
        let t = words("Contoso-Bank (Société Générale) ltd");
        assert!(contains_phrase(&t, &words("societe generale")));
        assert!(!contains_phrase(&t, &words("general")));
        assert!(!contains_phrase(&t, &[]));
    }

    #[test]
    fn domains() {
        assert_eq!(
            normalize_domain("Mail.Example.COM."),
            Some("mail.example.com".into())
        );
        assert_eq!(normalize_domain("bad..name"), None);
        assert_eq!(normalize_domain("-x.test"), None);
        assert!(under("a.b.test", "test"));
        assert!(under("test", "test"));
        assert!(!under("contest", "test"));
        assert!(!under("example.com.evil.org", "example.com"));
    }

    #[test]
    fn ranges() {
        let (ip, len) = parse_cidr("10.20.0.0/16").unwrap();
        assert!(in_any(ip, len, &PRIVATE));
        let (ip, len) = parse_cidr("198.51.100.0/25").unwrap();
        assert!(in_any(ip, len, &DOCUMENTATION));
        assert!(!in_any(ip, len, &PRIVATE));
        let (ip, len) = parse_cidr("0.0.0.0/0").unwrap();
        assert!(!in_any(ip, len, &PRIVATE));
        assert!(parse_cidr("10.0.0.0/33").is_none());
        assert!(parse_cidr("10.0.0.0").is_none());
    }

    #[test]
    fn deny_lists_and_fictional_domains() {
        let mut policy = WorldPolicy::default();
        policy.deny.people = vec!["Jeanne Dupré".into()];
        policy.deny.domains = vec!["real-corp.example".into()];
        let mut r = Rules::new(&policy, 10);
        r.text("x", "Contact: jeanne dupre, finance");
        r.domain("d1", "www.northwind.example");
        r.domain("d2", "intranet.real-corp.example");
        r.domain("d3", "acme-industries.com");
        let rules: Vec<(&str, &str)> = r
            .findings
            .iter()
            .map(|f| (f.path.as_str(), f.rule.as_str()))
            .collect();
        assert_eq!(
            rules,
            [
                ("x", "deny_listed"),
                ("d2", "deny_listed"),
                ("d3", "non_fictional_domain")
            ]
        );
    }
}
