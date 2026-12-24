//! Reverse index over public scanner templates (docs/06 §4.3, source 3).
//!
//! Templates in the widely used community YAML format are read leniently (it is a third-party
//! format; unknown keys are ignored). From each template the index extracts:
//!
//! * identifiers: `id`, `info.name`, `info.severity`, `info.reference`, `info.tags`,
//!   `info.classification.cve-id` / `cwe-id`, `info.metadata.vendor` / `product`;
//! * request shapes: for `http` (or legacy `requests`) blocks, the method and path of each
//!   `path` entry or `raw` request, for `headless` blocks the URL of each `navigate` step,
//!   with `{{…}}` placeholders turned into literals where they are constant (`variables`,
//!   `payloads` lists and files, and the helper functions of [`crate`]'s small expression
//!   evaluator) and into wildcards otherwise, plus what the template puts in headers and
//!   body; for `network` / `tcp` blocks, literal markers of each input's `data`.
//!
//! An observation matching a shape is labelled with the template's identifiers and stage
//! `check`. A shape names a template only when something in it identifies one: a target that
//! few templates send and that has enough letters and digits of its own, or a value in the
//! body or a header that few templates use (field names do not count, and neither does a
//! word that a placeholder may continue). A request is labelled when it carries such a value,
//! or when its target identifies the template and every constant part of the body and every
//! header the template sets for its own sake is there too. A request that every form,
//! scanner or browser could send is therefore not labelled.
//!
//! **A vulnerability is named only on evidence of the check**, since requests that lead up to
//! a check are sent by anybody: the request holds something that marks an exploit
//! ([`TemplateConfig::payload_marks`]); or, for a template that sends no exploit, an
//! identifying value of a header or the body; or the request is all there is to the check
//! (one fetch of a page that no other template asks for, with no script, log-in or version
//! comparison). Otherwise the contribution names the template only, without vulnerability or
//! product, at [`TemplateConfig::probe_confidence`]. A
//! password guess is told from a check in the same way: a request that sends a credential and
//! no exploit identifies its template only by a password of the template's own (or an
//! `Authorization` value of its own), and the pages a template that logs in fetches on the
//! way, without anything of their own, are not indexed. Neither is a fetch of a file under a
//! random name.
//!
//! Response matchers (`matchers`, `matchers-condition`, `extractors`) judge the answer, not
//! the request, and are not read: two templates that send the same request cannot be told
//! apart from the request.
//!
//! The canonical form of a target (the order of repeated parameters, empty parameters,
//! `+` and `%20`), where a target is cut, and what the helpers return are as nuclei 3.11.1
//! sends them (`tests/fixtures/captured-nuclei-3.11.1-reader`).
//!
//! Payload files are read only from under the root set with
//! [`TemplateIndexBuilder::set_root`] ([`TemplateIndexBuilder::add_dir`] sets it to the
//! directory it was given), with bounded size.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use memchr::memmem;
use serde::{Deserialize, Serialize};
use serde_yaml_ng::Value;

use crate::combine::{Contribution, SourceKind};
use crate::dsl;
use crate::field::origin_form;
use crate::identify::{
    Open, Place, Postings, Seen, all_words, alnum, canonical_bytes, canonical_target,
    credential_values, distinctive_alnum, has_mark, read_all, read_byte, sends_credential,
    value_words,
};
use crate::library::{is_cve, normalize_vuln_id, valid_technique};
use crate::limits::Limits;
use crate::observation::Observation;
use crate::stage::Stage;
use crate::transform::url_decode;

/// Settings of the reverse index.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TemplateConfig {
    /// Confidence of a shape match.
    pub base_confidence: f64,
    /// Added when at least one header or body marker also matched.
    pub marker_bonus: f64,
    /// Ceiling for template matches.
    pub max_confidence: f64,
    /// Confidence of a label matched on the URL alone, with no header or body and nothing
    /// that marks an exploit in it: any browser can be sent to any page. Not of the one fetch
    /// a check consists of, which has [`TemplateConfig::base_confidence`].
    pub url_confidence: f64,
    /// Confidence of a label that names no vulnerability although its template has one: the
    /// request is one the template sends, but it carries nothing of the check itself.
    pub probe_confidence: f64,
    /// Fewest letters and digits of a body or header value that can identify a template.
    pub min_identifying_value: usize,
    /// A match counts only when the literal bytes it matched are at least this share of those
    /// of the most specific match of the same observation: `…/plugins/x/readme.txt` wins over
    /// `…/wp-content/…`. In `0.0..=1.0`; 0 keeps every match.
    pub min_specificity: f64,
    /// An observation that still matches more templates than this is a request that many
    /// checks send (a login, a favicon): it names none of them. For the same reason a
    /// target or a value that more templates than this use identifies none of them.
    pub max_labels: usize,
    /// Letters and digits a path needs to match without a marker, percent-decoded.
    pub strong_path_literal: usize,
    /// Letters and digits (percent-decoded) from which a path names its template even when each of its words
    /// is in many templates; a shorter one needs a word few templates have
    /// (`/administrator/`, `/config.php` and `/index.asp` are anybody's).
    pub long_path_literal: usize,
    /// Shortest body literal used as a marker.
    pub min_body_marker: usize,
    /// Shortest network payload literal used as a marker.
    pub min_payload_marker: usize,
    /// Headers that every client sends (compared case-insensitively). A value a template sets
    /// for one of them is required only when at most `max_labels` templates use it or it
    /// holds one of `payload_marks`, and identifies a template only in the second case.
    pub generic_headers: Vec<String>,
    /// What marks an exploit: substrings, compared percent-decoded and without regard to
    /// case, that ordinary requests do not hold (in an XML body `<` and `'` do not count, in
    /// a JSON one `\\`). See [`TemplateIndexBuilder::build`].
    pub payload_marks: Vec<String>,
    /// Names of fields and placeholders that hold a password or a like secret: a request
    /// with one is a log-in. An entry matches a part of a name (`log_pass`), and one of five
    /// letters or more, or `pwd`, anywhere in it (`j_password`).
    pub credential_fields: Vec<String>,
    /// Headers never compared: what a client computes itself.
    pub ignored_headers: Vec<String>,
    /// ATT&CK techniques attached to every template match (empty by default; scanner checks
    /// are often labelled with the active-scanning technique by operators).
    pub techniques: Vec<String>,
}

impl Default for TemplateConfig {
    fn default() -> Self {
        Self {
            base_confidence: crate::defaults::TEMPLATE_BASE_CONFIDENCE,
            marker_bonus: crate::defaults::TEMPLATE_MARKER_BONUS,
            max_confidence: crate::defaults::TEMPLATE_MAX_CONFIDENCE,
            url_confidence: crate::defaults::TEMPLATE_URL_CONFIDENCE,
            probe_confidence: crate::defaults::TEMPLATE_PROBE_CONFIDENCE,
            min_identifying_value: crate::defaults::TEMPLATE_MIN_IDENTIFYING_VALUE,
            min_specificity: crate::defaults::TEMPLATE_MIN_SPECIFICITY,
            max_labels: crate::defaults::TEMPLATE_MAX_LABELS,
            strong_path_literal: 8,
            long_path_literal: crate::defaults::TEMPLATE_LONG_PATH_LITERAL,
            min_body_marker: 8,
            min_payload_marker: 6,
            generic_headers: [
                "host",
                "user-agent",
                "accept",
                "accept-language",
                "accept-encoding",
                "accept-charset",
                "connection",
                "content-type",
                "cookie",
                "origin",
                "referer",
                "upgrade-insecure-requests",
                "cache-control",
                "pragma",
                "te",
                "dnt",
                "x-requested-with",
            ]
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
            payload_marks: [
                // Markup, quoting and expression syntax.
                "${",
                "<",
                "'",
                "`",
                "|",
                "\\",
                "() {",
                "{{",
                "%{",
                "#{",
                "$(",
                ")(",
                "<script",
                "<svg",
                "<img",
                "<iframe",
                "<?php",
                "<%",
                "<!entity",
                // Paths out of the web root, and files of the system.
                "../",
                "..;",
                "..\\",
                "/./",
                "/etc/",
                "web-inf",
                "win.ini",
                // Commands, code and queries.
                "/bin/",
                "cmd.exe",
                "whoami",
                "phpinfo",
                "md5(",
                "sleep(",
                "system(",
                "exec(",
                "eval(",
                "alert(",
                "select ",
                "union select",
                "waitfor delay",
                // Line breaks and NUL smuggled into a target or a header, and the hosts that
                // record that a target called out.
                "\r",
                "\n",
                "\0",
                "interact.sh",
                "oast.",
            ]
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
            credential_fields: [
                "password",
                "passwd",
                "passw",
                "pwd",
                "pass",
                "pw",
                "userpass",
                "secret",
                "secretkey",
            ]
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
            ignored_headers: vec!["content-length".to_owned()],
            techniques: Vec::new(),
        }
    }
}

/// What the index knows about one template.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TemplateInfo {
    /// Template identifier.
    pub id: String,
    /// `info.name`.
    pub name: Option<String>,
    /// `info.severity`.
    pub severity: Option<String>,
    /// CVE identifiers.
    pub vulns: Vec<String>,
    /// CWE identifiers.
    pub cwe: Vec<String>,
    /// `info.metadata.product` (with vendor when present).
    pub product: Option<String>,
    /// `info.reference`.
    pub references: Vec<String>,
    /// `info.tags`.
    pub tags: Vec<String>,
    /// File the template came from.
    pub origin: String,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Tok {
    Lit(Vec<u8>),
    Wild,
    /// A leading `{{BaseURL}}`: the path under which the target is, so any bytes up to the
    /// query that a base path can hold ([`base_reach`]).
    Base,
    /// One of a payload list that is too long to expand into separate shapes.
    OneOf(Arc<Alt>),
}

/// The items of a long payload list, with an automaton to find them.
#[derive(Debug)]
pub(crate) struct Alt {
    /// Sorted, distinct.
    items: Vec<Vec<u8>>,
    /// The distinct lengths of the items.
    lens: Vec<usize>,
    ac: AhoCorasick,
}

impl PartialEq for Alt {
    fn eq(&self, other: &Self) -> bool {
        self.items == other.items
    }
}

/// Most items and total bytes of one list kept as [`Tok::OneOf`]; a longer one becomes a
/// wildcard, so that a list is never silently cut.
const MAX_ALT_ITEMS: usize = 4096;
const MAX_ALT_BYTES: usize = 128 * 1024;
/// Most tokens of a partly constant variable.
const MAX_PARTIAL_TOKS: usize = 16;
/// Most body literals one shape requires, longest first.
const MAX_BODY_MARKERS: usize = 6;
/// Most positions the matcher follows through one shape.
const MAX_REACH: usize = 128;
/// Largest payload file read, and most payload files cached.
const MAX_PAYLOAD_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_PAYLOAD_FILES: usize = 2048;

impl Alt {
    pub(crate) fn new(mut items: Vec<Vec<u8>>) -> Option<Arc<Self>> {
        items.sort();
        items.dedup();
        let bytes: usize = items.iter().map(Vec::len).sum();
        if items.iter().all(Vec::is_empty) || items.len() > MAX_ALT_ITEMS || bytes > MAX_ALT_BYTES {
            return None;
        }
        let ac = AhoCorasickBuilder::new()
            .match_kind(MatchKind::Standard)
            .build(items.iter().filter(|i| !i.is_empty()))
            .ok()?;
        let mut lens: Vec<usize> = items.iter().map(Vec::len).collect();
        lens.sort_unstable();
        lens.dedup();
        Some(Arc::new(Self { items, lens, ac }))
    }

    pub(crate) fn items(&self) -> &[Vec<u8>] {
        &self.items
    }

    /// Whether one item of the list is nothing at all.
    fn may_be_empty(&self) -> bool {
        self.lens.first() == Some(&0)
    }

    /// The ends (relative to `s`) of the items that `s` starts with.
    fn prefixes<'a>(&'a self, s: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
        self.lens.iter().copied().filter(move |&n| {
            s.get(..n).is_some_and(|head| {
                self.items
                    .binary_search_by(|i| i.as_slice().cmp(head))
                    .is_ok()
            })
        })
    }
}

/// What a template puts in one header.
#[derive(Clone, Debug, PartialEq)]
struct HeaderMarker {
    /// Lower case.
    name: String,
    /// Constant parts of the value, all of which must occur in it, each with the ends that
    /// touch an unknown part; empty when the header only has to be there.
    lits: Vec<(Vec<u8>, Open)>,
    /// One of the parts marks an exploit.
    marked: bool,
    /// Whether this alone can name the template (set when the index is built).
    identifying: bool,
    /// Whether this is evidence of the check itself (set when the index is built).
    names: bool,
}

/// A constant part of the body a template sends.
#[derive(Clone, Debug, PartialEq)]
struct BodyMarker {
    /// Without carriage returns.
    lit: Vec<u8>,
    open: Open,
    marked: bool,
    identifying: bool,
    names: bool,
}

#[derive(Clone, Debug)]
struct HttpShape {
    template: u32,
    method: String,
    raw: Vec<Tok>,
    decoded: Vec<Tok>,
    /// The target alone can name the template (set when the index is built).
    strong: bool,
    /// All of the shape's words together name the template, though none of its values does
    /// alone: it then has to be there whole (set when the index is built).
    whole: bool,
    /// The target marks an exploit.
    target_marked: bool,
    /// The request sends a password.
    login: bool,
    /// A traversal to a well-known file and nothing of the template's own (set when the index
    /// is built): it names no vulnerability and no product.
    generic_read: bool,
    /// The target writes a dot segment half-encoded (`.%2e`), which exploits one server's
    /// decoding: a request that does so too is the check, however common the other words.
    half_encoded: bool,
    /// Some request of the template marks an exploit, so that only such a request is the
    /// check itself and the others lead up to it (set when the template is read).
    template_marked: bool,
    /// Some request of the template sends a password, so that a request that only fetches a
    /// page is a step of its session (set when the template is read).
    template_logs_in: bool,
    /// The template is one fetch of a page that no other template asks for: the request is
    /// the whole check (set when the template is read, and by what the corpus sends).
    whole_check: bool,
    headers: Vec<HeaderMarker>,
    bodies: Vec<BodyMarker>,
    describe: String,
}

#[derive(Clone, Debug)]
struct NetShape {
    template: u32,
    markers: Vec<Vec<u8>>,
}

/// A template skipped or partially used, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkippedTemplate {
    /// File.
    pub origin: String,
    /// Reason.
    pub reason: String,
}

/// Outcome of building an index.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TemplateLoadReport {
    /// Templates indexed (at least one shape).
    pub loaded: usize,
    /// HTTP request shapes indexed.
    pub http_shapes: usize,
    /// Network shapes indexed.
    pub network_shapes: usize,
    /// Templates not indexed.
    pub skipped: Vec<SkippedTemplate>,
}

/// Accumulates templates, then builds a [`TemplateIndex`].
#[derive(Clone, Debug)]
pub struct TemplateIndexBuilder {
    cfg: TemplateConfig,
    limits: Limits,
    root: Option<PathBuf>,
    payload_files: HashMap<PathBuf, Option<Arc<Vec<Vec<u8>>>>>,
    templates: Vec<TemplateInfo>,
    ids: HashSet<String>,
    http: Vec<HttpShape>,
    net: Vec<NetShape>,
    report: TemplateLoadReport,
    files_read: usize,
}

/// The built reverse index.
#[derive(Clone, Debug)]
pub struct TemplateIndex {
    cfg: TemplateConfig,
    max_body_bytes: usize,
    max_target_bytes: usize,
    templates: Vec<TemplateInfo>,
    http: Vec<HttpShape>,
    http_ac: Option<AhoCorasick>,
    http_pattern_shapes: Vec<Vec<u32>>,
    http_unanchored: Vec<u32>,
    net: Vec<NetShape>,
    net_ac: Option<AhoCorasick>,
    net_pattern_shapes: Vec<Vec<u32>>,
}

impl Default for TemplateIndex {
    fn default() -> Self {
        TemplateIndexBuilder::new(TemplateConfig::default(), Limits::default())
            .build()
            .0
    }
}

fn s(v: Option<&Value>) -> Option<String> {
    match v? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn str_list(v: Option<&Value>, max: usize) -> Vec<String> {
    match v {
        Some(Value::Sequence(seq)) => seq.iter().take(max).filter_map(|x| s(Some(x))).collect(),
        Some(other) => s(Some(other))
            .map(|x| {
                x.split(',')
                    .map(|p| p.trim().to_owned())
                    .filter(|p| !p.is_empty())
                    .take(max)
                    .collect()
            })
            .unwrap_or_default(),
        None => Vec::new(),
    }
}

/// Like [`str_list`], for values in which a comma is data (request paths).
fn str_list_whole(v: Option<&Value>, max: usize) -> Vec<String> {
    match v {
        Some(Value::Sequence(seq)) => seq.iter().take(max).filter_map(|x| s(Some(x))).collect(),
        Some(other) => s(Some(other)).into_iter().collect(),
        None => Vec::new(),
    }
}

const CONTEXT_PLACEHOLDERS: &[&str] = &[
    "BaseURL",
    "RootURL",
    "Hostname",
    "Host",
    "Port",
    "Scheme",
    "FQDN",
    "RDN",
    "DN",
    "SD",
    "tld",
    "Path",
    "File",
    "interactsh-url",
];

/// A payload list: its items, in order.
type Payloads = BTreeMap<String, Arc<Vec<Vec<u8>>>>;

/// Partly constant variables, by name.
type Partial = BTreeMap<String, Vec<Tok>>;
static NO_PARTIAL: Partial = BTreeMap::new();

struct Subst<'a> {
    vars: &'a dsl::Vars,
    /// Variables that are only partly constant (`{{randstr}}.php`): their tokens.
    partial: &'a Partial,
    payloads: &'a Payloads,
    /// Most separate variants payload expansion may produce.
    max: usize,
}

pub(crate) fn push_tok(variants: &mut [Vec<Tok>], t: &Tok) {
    for v in variants.iter_mut() {
        match (t, v.last_mut()) {
            (Tok::Wild, Some(Tok::Wild)) => {}
            (Tok::Lit(l), Some(Tok::Lit(prev))) => prev.extend_from_slice(l),
            _ => v.push(t.clone()),
        }
    }
}

/// The names of the payload lists an expression refers to.
fn referenced<'a>(expr: &str, payloads: &'a Payloads) -> Vec<&'a str> {
    let words: HashSet<&str> = expr
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        .collect();
    payloads
        .keys()
        .map(String::as_str)
        .filter(|k| words.contains(k))
        .collect()
}

/// The values a placeholder stands for: one literal, a payload list, or nothing known.
enum Resolved {
    One(Vec<u8>),
    Many(Vec<Vec<u8>>),
    Unknown,
}

fn resolve(expr: &str, sub: &Subst<'_>) -> Resolved {
    // An inner placeholder (`url_encode('{{x}}')`) is expanded by the engine first: not here.
    if expr.contains("{{") {
        return Resolved::Unknown;
    }
    if let Some(list) = sub.payloads.get(expr) {
        return Resolved::Many(list.as_ref().clone());
    }
    if let Some(v) = sub.vars.get(expr) {
        return Resolved::One(v.clone());
    }
    if let Some(v) = dsl::eval(expr, sub.vars) {
        return Resolved::One(v);
    }
    // A helper applied to one payload list: `url_encode(path)`.
    if let [name] = referenced(expr, sub.payloads).as_slice()
        && let Some(list) = sub.payloads.get(*name)
        && list.len() <= MAX_ALT_ITEMS
    {
        let mut vars = sub.vars.clone();
        let mut out = Vec::with_capacity(list.len());
        for item in list.iter() {
            vars.insert((*name).to_owned(), item.clone());
            match dsl::eval(expr, &vars) {
                Some(v) => out.push(v),
                None => return Resolved::Unknown,
            }
        }
        return Resolved::Many(out);
    }
    Resolved::Unknown
}

/// A payload item as a literal: a leading context placeholder is dropped, constant
/// placeholders are evaluated; `None` when the item still depends on something else.
fn item_literal(item: &[u8], vars: &dsl::Vars) -> Option<Vec<u8>> {
    let Ok(text) = std::str::from_utf8(item) else {
        return Some(item.to_vec());
    };
    if !text.contains("{{") {
        return Some(item.to_vec());
    }
    let toks = tokenize(
        text,
        &Subst {
            vars,
            partial: &NO_PARTIAL,
            payloads: &Payloads::new(),
            max: 1,
        },
    );
    match toks.into_iter().next().unwrap_or_default().as_slice() {
        [Tok::Lit(l)] => Some(l.clone()),
        [Tok::Base, Tok::Lit(l)] => Some(l.clone()),
        _ => None,
    }
}

/// Tokenises a template string into one or more token lists (payload expansion).
fn tokenize(text: &str, sub: &Subst<'_>) -> Vec<Vec<Tok>> {
    let mut variants: Vec<Vec<Tok>> = vec![Vec::new()];
    let mut rest = text;
    let mut first = true;
    while !rest.is_empty() {
        let Some(open) = rest.find("{{") else {
            push_tok(&mut variants, &Tok::Lit(rest.as_bytes().to_vec()));
            break;
        };
        let (before, after_open) = rest.split_at(open);
        if !before.is_empty() {
            push_tok(&mut variants, &Tok::Lit(before.as_bytes().to_vec()));
        }
        let after_open = after_open.get(2..).unwrap_or("");
        let Some(close) = dsl::closing(after_open) else {
            push_tok(
                &mut variants,
                &Tok::Lit(format!("{{{{{after_open}").into_bytes()),
            );
            break;
        };
        let name = after_open.get(..close).unwrap_or("").trim();
        rest = after_open.get(close + 2..).unwrap_or("");
        let at_start = first && before.is_empty();
        first = false;
        if name == "RootURL" && at_start {
            continue;
        }
        if name == "BaseURL" && at_start {
            push_tok(&mut variants, &Tok::Base);
            continue;
        }
        if CONTEXT_PLACEHOLDERS.contains(&name) {
            push_tok(&mut variants, &Tok::Wild);
            continue;
        }
        if let Some(toks) = sub.partial.get(name) {
            for t in toks {
                push_tok(&mut variants, t);
            }
            continue;
        }
        match resolve(name, sub) {
            Resolved::One(v) => push_tok(&mut variants, &Tok::Lit(v)),
            Resolved::Unknown if dsl::names_nothing(name) => {
                let written = after_open.get(..close).unwrap_or("");
                let text = ["{{", written, "}}"].concat();
                push_tok(&mut variants, &Tok::Lit(text.into_bytes()));
            }
            Resolved::Unknown => push_tok(&mut variants, &Tok::Wild),
            Resolved::Many(list) => {
                let literals: Vec<Option<Vec<u8>>> =
                    list.iter().map(|i| item_literal(i, sub.vars)).collect();
                if !list.is_empty() && variants.len().saturating_mul(list.len()) <= sub.max {
                    let mut next = Vec::with_capacity(variants.len() * list.len());
                    for v in &variants {
                        for item in &literals {
                            let mut nv = vec![v.clone()];
                            match item {
                                Some(l) => push_tok(&mut nv, &Tok::Lit(l.clone())),
                                None => push_tok(&mut nv, &Tok::Wild),
                            }
                            next.extend(nv);
                        }
                    }
                    variants = next;
                } else {
                    match Alt::new(literals.into_iter().flatten().collect()) {
                        Some(alt) => push_tok(&mut variants, &Tok::OneOf(alt)),
                        None => push_tok(&mut variants, &Tok::Wild),
                    }
                }
            }
        }
    }
    variants
}

/// Ends a target before the first byte `stop` accepts, which the engine does not send.
fn cut_at(toks: Vec<Tok>, stop: impl Fn(u8) -> bool) -> Vec<Tok> {
    let mut out = Vec::with_capacity(toks.len());
    for t in toks {
        match t {
            Tok::Lit(mut l) => {
                if let Some(i) = l.iter().position(|b| stop(*b)) {
                    l.truncate(i);
                    out.push(Tok::Lit(l));
                    break;
                }
                out.push(Tok::Lit(l));
            }
            other => out.push(other),
        }
    }
    out
}

/// The literals of a token list, each with the ends at which it touches a wildcard. (A
/// payload list is not one: the reader knows its items.)
fn literals(toks: &[Tok]) -> impl Iterator<Item = (&[u8], Open)> {
    let unknown = |t: Option<&Tok>| t == Some(&Tok::Wild);
    toks.iter().enumerate().filter_map(move |(i, t)| {
        let Tok::Lit(l) = t else {
            return None;
        };
        let open = Open {
            start: unknown(i.checked_sub(1).and_then(|p| toks.get(p))),
            end: unknown(toks.get(i + 1)),
        };
        Some((l.as_slice(), open))
    })
}

/// The tokens up to the query, `true` when there is no query.
fn path_of(toks: &[Tok]) -> (Vec<Tok>, bool) {
    let mut out = Vec::with_capacity(toks.len());
    for t in toks {
        match t {
            Tok::Lit(l) => {
                if let Some(q) = l.iter().position(|b| *b == b'?') {
                    out.push(Tok::Lit(l.get(..q).unwrap_or_default().to_vec()));
                    return (out, false);
                }
                out.push(t.clone());
            }
            other => out.push(other.clone()),
        }
    }
    (out, true)
}

/// Whether a path holds a part that is not known. (A payload list is known: its items.)
fn path_has_wildcard(toks: &[Tok]) -> bool {
    path_of(toks).0.contains(&Tok::Wild)
}

/// Whether a target fetches a file under a random name: no query, and a last segment that is
/// unknown but for an extension. Any upload or generated file is asked for like that.
fn fetches_random_file(toks: &[Tok]) -> bool {
    let (path, no_query) = path_of(toks);
    let (mut unknown, mut list, mut name) = (false, false, Vec::new());
    for t in &path {
        match t {
            Tok::Lit(l) => match l.iter().rposition(|b| *b == b'/') {
                Some(slash) => {
                    (unknown, list) = (false, false);
                    name = l.get(slash + 1..).unwrap_or_default().to_vec();
                }
                None => name.extend_from_slice(l),
            },
            Tok::Wild => unknown = true,
            Tok::OneOf(_) => list = true,
            Tok::Base => {}
        }
    }
    no_query && unknown && !list && (name.is_empty() || name.first() == Some(&b'.'))
}

/// Whether the target's literals mark an exploit (a list: when every item does).
fn target_is_marked(toks: &[Tok], marks: &[String]) -> bool {
    toks.iter().any(|t| match t {
        Tok::Lit(l) => has_mark(l, Place::Line, marks),
        Tok::OneOf(alt) => alt.items().iter().all(|i| has_mark(i, Place::Line, marks)),
        Tok::Wild | Tok::Base => false,
    })
}

/// Whether a `%` of `l` is not followed by two hexadecimal digits. A `%` at the very end may
/// be followed by digits that are not known.
fn bad_escape(l: &[u8]) -> bool {
    l.iter().enumerate().any(|(i, &b)| {
        b == b'%'
            && l.get(i + 1..i + 3)
                .is_some_and(|d| !d.iter().all(u8::is_ascii_hexdigit))
    })
}

/// nuclei 3.11.1 sends a path in which some `%` starts no escape with every `%` of the path
/// written as `%25` (not in an `unsafe` request).
fn escape_bad_path(toks: Vec<Tok>) -> Vec<Tok> {
    let (path, _) = path_of(&toks);
    // A `%` that ends the path (before a query or the end) starts no escape either.
    let ends_path = matches!(path.last(), Some(Tok::Lit(l)) if l.last() == Some(&b'%')
        || l.len() >= 2 && l.get(l.len() - 2) == Some(&b'%'));
    let bad = ends_path
        || path.iter().any(|t| match t {
            Tok::Lit(l) => bad_escape(l),
            Tok::OneOf(alt) => alt.items().iter().any(|i| bad_escape(i)),
            Tok::Wild | Tok::Base => false,
        });
    if !bad {
        return toks;
    }
    let escape = |l: &[u8]| {
        let mut out = Vec::with_capacity(l.len());
        for &b in l {
            out.push(b);
            if b == b'%' {
                out.extend_from_slice(b"25");
            }
        }
        out
    };
    let mut in_query = false;
    toks.into_iter()
        .map(|t| match t {
            Tok::Lit(l) if !in_query => {
                let q = l.iter().position(|b| *b == b'?');
                in_query = q.is_some();
                let (path, query) = l.split_at(q.unwrap_or(l.len()));
                let mut out = escape(path);
                out.extend_from_slice(query);
                Tok::Lit(out)
            }
            Tok::OneOf(alt) if !in_query => {
                Alt::new(alt.items().iter().map(|i| escape(i)).collect())
                    .map_or(Tok::Wild, Tok::OneOf)
            }
            other => other,
        })
        .collect()
}

fn decode_toks(toks: &[Tok]) -> Vec<Tok> {
    toks.iter()
        .map(|t| match t {
            Tok::Lit(l) => Tok::Lit(url_decode(l, usize::MAX)),
            Tok::Wild => Tok::Wild,
            Tok::Base => Tok::Base,
            Tok::OneOf(alt) => {
                let decoded = alt
                    .items
                    .iter()
                    .map(|i| url_decode(i, usize::MAX))
                    .collect();
                Alt::new(decoded).map_or(Tok::Wild, Tok::OneOf)
            }
        })
        .collect()
}

fn longest_lit(toks: &[Tok]) -> Option<&[u8]> {
    toks.iter()
        .filter_map(|t| match t {
            Tok::Lit(l) => Some(l.as_slice()),
            Tok::Wild | Tok::Base | Tok::OneOf(_) => None,
        })
        .max_by_key(|l| l.len())
}

/// Drops list items that would leave the shape too generic to match on its own; `false` when
/// nothing distinctive is left.
fn keep_strong_items(toks: &mut [Tok], min: usize) -> bool {
    let without: Vec<Tok> = toks
        .iter()
        .map(|t| match t {
            Tok::OneOf(_) => Tok::Wild,
            other => other.clone(),
        })
        .collect();
    let fixed = distinctive_alnum(&without);
    if fixed >= min {
        return true;
    }
    for t in toks.iter_mut() {
        if let Tok::OneOf(alt) = t {
            let kept: Vec<Vec<u8>> = alt
                .items
                .iter()
                .filter(|i| fixed + alnum(i) >= min)
                .cloned()
                .collect();
            match Alt::new(kept) {
                Some(a) => *t = Tok::OneOf(a),
                None => return false,
            }
        }
    }
    distinctive_alnum(toks) >= min
}

/// Bytes that stand for the requests a canonical target matches, for counting templates that
/// send the same one: a leading wildcard (a base URL) does not set two targets apart.
fn target_key(method: &str, toks: &[Tok]) -> Vec<u8> {
    let mut key = method.as_bytes().to_vec();
    key.push(b' ');
    let skip = usize::from(toks.first() == Some(&Tok::Base));
    for t in toks.iter().skip(skip) {
        match t {
            Tok::Lit(l) => key.extend_from_slice(l),
            Tok::Wild => key.push(0),
            Tok::Base => key.push(3),
            Tok::OneOf(alt) => {
                for i in &alt.items {
                    key.push(1);
                    key.extend_from_slice(i);
                }
                key.push(2);
            }
        }
    }
    key
}

fn toks_to_string(toks: &[Tok]) -> String {
    toks.iter()
        .map(|t| match t {
            Tok::Lit(l) => String::from_utf8_lossy(l).into_owned(),
            Tok::Wild | Tok::Base => "*".to_owned(),
            Tok::OneOf(alt) => format!("<one of {}>", alt.items.len()),
        })
        .collect()
}

/// Literal bytes every match of the shape has: how specific it is.
fn literal_len(toks: &[Tok]) -> usize {
    toks.iter()
        .map(|t| match t {
            Tok::Lit(l) => l.len(),
            Tok::Wild | Tok::Base => 0,
            Tok::OneOf(alt) => alt.lens.first().copied().unwrap_or(0),
        })
        .fold(0, usize::saturating_add)
}

/// One template's best match of an observation.
struct Hit {
    /// The request carries something of the check itself (or the template names no
    /// vulnerability).
    names: bool,
    confidence: f64,
    /// Literal bytes of the shape and of the markers that matched.
    specificity: usize,
    why: String,
}

/// Records a match, keeping the most specific (then most confident) one per template.
fn record(best: &mut BTreeMap<u32, Hit>, template: u32, hit: Hit) {
    match best.entry(template) {
        std::collections::btree_map::Entry::Vacant(e) => {
            e.insert(hit);
        }
        std::collections::btree_map::Entry::Occupied(mut e) => {
            let old = e.get();
            if (hit.names, hit.specificity, hit.confidence)
                > (old.names, old.specificity, old.confidence)
            {
                e.insert(hit);
            }
        }
    }
}

/// Where the next token may start.
enum Reach {
    /// At any position from this one on (after a wildcard).
    From(usize),
    /// At any position up to this one (after a base URL).
    Until(usize),
    /// At one of these positions.
    At(Vec<usize>),
}

/// Keeps the reachable positions sorted and bounded; the largest is always kept, so that a
/// shape ending in a literal still matches at the end of a long target.
fn bounded(mut at: Vec<usize>) -> Vec<usize> {
    at.sort_unstable();
    at.dedup();
    if at.len() > MAX_REACH
        && let Some(&last) = at.last()
    {
        at.truncate(MAX_REACH - 1);
        at.push(last);
    }
    at
}

/// How far into the target `s` a base URL may reach: it holds no `..` segment (nor `..;`),
/// no NUL and no empty segment, escaped or not. One pass over `s`.
fn base_reach(s: &[u8]) -> usize {
    let mut i = 0usize;
    // Where the segment being read starts, its dots, and whether it holds anything else.
    let (mut start, mut dots, mut other) = (0usize, 0usize, false);
    let mut after_separator = false;
    loop {
        let next = read_byte(s, i).filter(|_| s.get(i) != Some(&b'?'));
        let dot_segment = !other && dots >= 2;
        let Some((byte, taken)) = next else {
            return if dot_segment { start } else { s.len() };
        };
        match byte {
            0 | b';' | b'/' | b'\\' if dot_segment => return start,
            0 => return i,
            b'/' | b'\\' => {
                // The base may end with one slash before a literal that starts with one.
                if after_separator {
                    return i;
                }
                (start, dots, other) = (i.saturating_add(taken), 0, false);
            }
            b'.' => dots += 1,
            _ => other = true,
        }
        after_separator = matches!(byte, b'/' | b'\\');
        i = i.saturating_add(taken);
    }
}

/// Files that every list of traversals asks for, and the words of their paths.
const WELL_KNOWN_FILES: [&str; 8] = [
    "etc/passwd",
    "etc/shadow",
    "etc/hosts",
    "etc/group",
    "win.ini",
    "boot.ini",
    "proc/self/environ",
    "web-inf/web.xml",
];
const WELL_KNOWN_WORDS: [&str; 17] = [
    "etc", "passwd", "shadow", "hosts", "group", "windows", "winnt", "system32", "drivers", "c",
    "win.ini", "boot.ini", "proc", "self", "environ", "web-inf", "web.xml",
];

/// The `..` segments (`....` too) of a literal: whether one is written all plain or all
/// escaped, and whether one mixes the two (`.%2e`), as an exploit of one server's decoding
/// does.
fn dot_segments(l: &[u8]) -> (bool, bool) {
    let (mut uniform, mut mixed) = (false, false);
    let (mut plain, mut escaped, mut other) = (0usize, 0usize, false);
    let mut i = 0usize;
    loop {
        let next = read_byte(l, i);
        let ends = next.is_none_or(|(b, _)| b"/\\=&?\"'<>(): ,\r\n\0".contains(&b));
        if ends {
            if !other && plain + escaped >= 2 {
                mixed |= plain > 0 && escaped > 0;
                uniform |= plain == 0 || escaped == 0;
            }
            (plain, escaped, other) = (0, 0, false);
        }
        let Some((byte, taken)) = next else {
            return (uniform, mixed);
        };
        if !ends {
            match (byte, taken) {
                (b'.', 1) => plain += 1,
                (b'.', _) => escaped += 1,
                _ => other = true,
            }
        }
        i = i.saturating_add(taken);
    }
}

/// The literals of a shape's target, the items of its lists included.
fn target_literals(toks: &[Tok]) -> impl Iterator<Item = &Vec<u8>> {
    toks.iter().flat_map(|t| match t {
        Tok::Lit(l) => std::slice::from_ref(l),
        Tok::OneOf(alt) => alt.items(),
        Tok::Wild | Tok::Base => &[],
    })
}

/// Whether a shape is a traversal to a well-known file and no more: its target and body hold
/// no word of their own that few templates have (`rare`). Any traversal list sends such a
/// request, whichever product's check does too.
fn generic_traversal(sh: &HttpShape, rare: impl Fn(&[u8]) -> bool) -> bool {
    let in_target = target_literals(&sh.raw);
    let (mut traverses, mut file) = (false, false);
    for lit in in_target.chain(sh.bodies.iter().map(|m| &m.lit)) {
        let (uniform, mixed) = dot_segments(lit);
        traverses |= uniform || mixed;
        let mut read = read_all(lit).to_ascii_lowercase();
        for b in &mut read {
            if *b == b'\\' {
                *b = b'/';
            }
        }
        file |= WELL_KNOWN_FILES
            .iter()
            .any(|f| memmem::find(&read, f.as_bytes()).is_some());
        let own = all_words(&read)
            .iter()
            .any(|w| !WELL_KNOWN_WORDS.iter().any(|k| k.as_bytes() == w) && rare(w));
        if own {
            return false;
        }
    }
    traverses && file
}

/// Whole-string match of the token list: `Wild` matches any bytes, `OneOf` one of its items
/// and `Base` at most `base_end` bytes ([`base_reach`] of `s`).
fn glob_match(toks: &[Tok], s: &[u8], base_end: usize) -> bool {
    let mut reach = Reach::At(vec![0]);
    let query = || s.iter().position(|b| *b == b'?').unwrap_or(s.len());
    for t in toks {
        reach = match t {
            Tok::Base => Reach::Until(query().min(base_end)),
            Tok::Wild => match reach {
                Reach::From(m) => Reach::From(m),
                Reach::Until(_) => Reach::From(0),
                Reach::At(at) => match at.first() {
                    Some(&m) => Reach::From(m),
                    None => return false,
                },
            },
            Tok::Lit(l) => match reach {
                Reach::Until(last) => Reach::At(bounded(
                    memmem::find_iter(s, l)
                        .take_while(|f| *f <= last)
                        .map(|f| f.saturating_add(l.len()))
                        .collect(),
                )),
                Reach::At(at) => Reach::At(
                    at.into_iter()
                        .filter(|&p| s.get(p..).is_some_and(|r| r.starts_with(l)))
                        .map(|p| p.saturating_add(l.len()))
                        .collect(),
                ),
                Reach::From(m) => {
                    let rest = s.get(m..).unwrap_or_default();
                    Reach::At(bounded(
                        memmem::find_iter(rest, l)
                            .map(|f| m.saturating_add(f).saturating_add(l.len()))
                            .collect(),
                    ))
                }
            },
            // An item that is nothing changes nothing after a wildcard.
            Tok::OneOf(alt) => match reach {
                Reach::From(m) if alt.may_be_empty() => Reach::From(m),
                Reach::Until(last) if alt.may_be_empty() => Reach::Until(last),
                Reach::Until(last) => Reach::At(bounded(
                    alt.ac
                        .find_overlapping_iter(s)
                        .filter(|f| f.start() <= last)
                        .map(|f| f.end())
                        .collect(),
                )),
                Reach::At(at) => Reach::At(bounded(
                    at.into_iter()
                        .filter_map(|p| s.get(p..).map(|rest| (p, rest)))
                        .flat_map(|(p, rest)| alt.prefixes(rest).map(move |n| p.saturating_add(n)))
                        .collect(),
                )),
                Reach::From(m) => Reach::At(bounded(
                    alt.ac
                        .find_overlapping_iter(s.get(m..).unwrap_or_default())
                        .map(|f| m.saturating_add(f.end()))
                        .collect(),
                )),
            },
        };
        if matches!(&reach, Reach::At(at) if at.is_empty()) {
            return false;
        }
    }
    match reach {
        Reach::From(m) => m <= s.len(),
        Reach::Until(last) => last >= s.len(),
        Reach::At(at) => at.contains(&s.len()),
    }
}

/// How the engine turns the text of a request into the bytes it sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Style {
    /// A URL (`path:`, `navigate`): the fragment is not sent.
    Url,
    /// A `raw` request: the target ends at the first space or `#`.
    Raw,
    /// A `raw` request of an `unsafe` block: sent as written.
    Unsafe,
}

struct RawReq {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: String,
}

/// Splits a request line into method and target, without the protocol version at its end
/// (which some templates write twice). The target may hold spaces.
fn request_line(line: &str) -> Option<(String, String)> {
    let (method, rest) = line.trim().split_once(char::is_whitespace)?;
    let mut target = rest.trim();
    while let Some((before, last)) = target.rsplit_once(char::is_whitespace)
        && last.starts_with("HTTP/")
    {
        target = before.trim_end();
    }
    (!method.is_empty() && !target.is_empty()).then(|| (method.to_owned(), target.to_owned()))
}

/// The part of a target before its first white space outside a `{{…}}` placeholder.
fn first_word(target: &str) -> &str {
    let mut at = 0usize;
    while let Some(rest) = target.get(at..) {
        let Some(c) = rest.chars().next() else {
            break;
        };
        if c.is_whitespace() {
            return target.get(..at).unwrap_or(target);
        }
        let placeholder = rest.strip_prefix("{{").and_then(dsl::closing);
        at += placeholder.map_or(c.len_utf8(), |end| end + 4);
    }
    target
}

fn parse_raw_request(raw: &str) -> Option<RawReq> {
    let text = raw.replace("\r\n", "\n");
    let mut lines = text.split('\n').peekable();
    // Engine annotations (`@timeout: 10s`, `@Host: …`) and blank lines precede the request.
    while let Some(l) = lines.peek() {
        if l.trim().is_empty() || l.trim_start().starts_with('@') {
            lines.next();
        } else {
            break;
        }
    }
    let (method, target) = request_line(lines.next()?)?;
    let mut headers = Vec::new();
    for l in lines.by_ref() {
        if l.trim().is_empty() {
            break;
        }
        if let Some((n, v)) = l.split_once(':') {
            headers.push((n.trim().to_owned(), v.trim().to_owned()));
        }
        if headers.len() > 64 {
            break;
        }
    }
    let body: Vec<&str> = lines.collect();
    Some(RawReq {
        method,
        target,
        headers,
        body: body.join("\n").trim_end().to_owned(),
    })
}

/// Whether a target names a fixed host of its own (`https://api.example.com/…`), as the
/// self-contained templates that check third-party tokens do: such a request never reaches
/// the scanned system.
fn fixed_host(target: &str) -> bool {
    let lower = target.to_ascii_lowercase();
    lower
        .strip_prefix("http://")
        .or_else(|| lower.strip_prefix("https://"))
        .is_some_and(|rest| !rest.starts_with("{{"))
}

/// Byte literals of a text network input: the constant segments of at least `min` bytes.
fn text_markers(data: &str, vars: &dsl::Vars, min: usize) -> Vec<Vec<u8>> {
    let unescaped = data.replace("\\r", "\r").replace("\\n", "\n");
    tokenize(
        &unescaped,
        &Subst {
            vars,
            partial: &NO_PARTIAL,
            payloads: &Payloads::new(),
            max: 1,
        },
    )
    .into_iter()
    .next()
    .unwrap_or_default()
    .into_iter()
    .filter_map(|t| match t {
        Tok::Lit(l) if l.len() >= min => Some(l),
        _ => None,
    })
    .take(4)
    .collect()
}

/// The template's constant `variables`, later ones allowed to use earlier ones.
fn variables(v: &Value) -> (dsl::Vars, Partial) {
    let mut vars = dsl::Vars::new();
    let mut partial = Partial::new();
    let Some(Value::Mapping(m)) = v.get("variables") else {
        return (vars, partial);
    };
    // Twice, so that a variable may also use one defined after it.
    for _ in 0..2 {
        for (k, val) in m.iter().take(64) {
            let (Some(k), Some(val)) = (s(Some(k)), s(Some(val))) else {
                continue;
            };
            let toks = tokenize(
                &val,
                &Subst {
                    vars: &vars,
                    partial: &partial,
                    payloads: &Payloads::new(),
                    max: 1,
                },
            );
            let toks = toks.into_iter().next().unwrap_or_default();
            match toks.as_slice() {
                [] => {
                    vars.insert(k, Vec::new());
                }
                [Tok::Lit(l)] => {
                    vars.insert(k, l.clone());
                }
                _ if toks.len() <= MAX_PARTIAL_TOKS
                    && literal_len(&toks) <= dsl::MAX_LEN
                    && toks.iter().any(|t| matches!(t, Tok::Lit(_))) =>
                {
                    partial.insert(k, toks);
                }
                _ => {}
            }
        }
    }
    (vars, partial)
}

/// The shapes of one template while it is read.
struct Shapes {
    http: Vec<HttpShape>,
    net: Vec<NetShape>,
    generic: usize,
    max: usize,
    /// Some request of the template marks an exploit.
    marked: bool,
    /// Some request of the template sends a password.
    logs_in: bool,
    /// Requests the template makes, the alternatives of one `path:` list counted once.
    requests: usize,
    /// Some request sends more than a browser does when it opens a page.
    sends_more: bool,
}

impl Shapes {
    fn full(&self) -> bool {
        self.http.len() + self.net.len() >= self.max
    }
}

impl HttpShape {
    fn same(&self, o: &HttpShape) -> bool {
        self.method == o.method
            && self.raw == o.raw
            && self.headers == o.headers
            && self.bodies == o.bodies
    }
}

impl TemplateIndexBuilder {
    /// A builder with the given settings.
    pub fn new(cfg: TemplateConfig, limits: Limits) -> Self {
        Self {
            cfg,
            limits,
            root: None,
            payload_files: HashMap::new(),
            templates: Vec::new(),
            ids: HashSet::new(),
            http: Vec::new(),
            net: Vec::new(),
            report: TemplateLoadReport::default(),
            files_read: 0,
        }
    }

    /// Sets the directory that payload files named by templates are relative to (the root of
    /// the template tree). Without it, payload files are not read and their placeholders are
    /// wildcards.
    pub fn set_root(&mut self, root: &Path) {
        self.root = Some(root.to_path_buf());
    }

    /// The lines of a payload file under the root: `None` when there is no root, the name
    /// leaves it, the file is missing or too large, or it holds more items than a list keeps.
    fn payload_file(&mut self, name: &str) -> Option<Arc<Vec<Vec<u8>>>> {
        let root = self.root.as_ref()?;
        let rel = Path::new(name);
        if name.is_empty()
            || rel
                .components()
                .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
        {
            return None;
        }
        let path = root.join(rel);
        if let Some(cached) = self.payload_files.get(&path) {
            return cached.clone();
        }
        if self.payload_files.len() >= MAX_PAYLOAD_FILES {
            return None;
        }
        let read = || -> Option<Arc<Vec<Vec<u8>>>> {
            let meta = std::fs::symlink_metadata(&path).ok()?;
            if !meta.is_file() || meta.len() > MAX_PAYLOAD_FILE_BYTES {
                return None;
            }
            let data = std::fs::read(&path).ok()?;
            let items: Vec<Vec<u8>> = data
                .split(|b| *b == b'\n')
                .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
                .filter(|l| !l.is_empty())
                .take(MAX_ALT_ITEMS + 1)
                .map(<[u8]>::to_vec)
                .collect();
            (items.len() <= MAX_ALT_ITEMS).then(|| Arc::new(items))
        };
        let out = read();
        self.payload_files.insert(path, out.clone());
        out
    }

    /// The payload lists of one request block: inline lists, files, or a single value.
    fn payloads(&mut self, req: &Value) -> Payloads {
        let mut payloads = Payloads::new();
        let Some(Value::Mapping(m)) = req.get("payloads") else {
            return payloads;
        };
        for (k, val) in m.iter().take(16) {
            let Some(k) = s(Some(k)) else {
                continue;
            };
            let list = match val {
                // An item left blank (`-`) is the empty string.
                Value::Sequence(items) if items.len() <= MAX_ALT_ITEMS => Some(Arc::new(
                    items
                        .iter()
                        .filter_map(|x| match x {
                            Value::Null => Some(String::new()),
                            other => s(Some(other)),
                        })
                        .map(String::into_bytes)
                        .collect(),
                )),
                // A string is a file name, or the items themselves, one per line. A list
                // that is too long is not cut: its placeholder stays a wildcard.
                Value::String(text) if text.contains('\n') => {
                    let items: Vec<Vec<u8>> = text
                        .lines()
                        .filter(|l| !l.is_empty())
                        .take(MAX_ALT_ITEMS + 1)
                        .map(|l| l.as_bytes().to_vec())
                        .collect();
                    (items.len() <= MAX_ALT_ITEMS).then(|| Arc::new(items))
                }
                Value::String(name) => self.payload_file(name),
                _ => None,
            };
            if let Some(list) = list {
                payloads.insert(k, list);
            }
        }
        payloads
    }

    fn skip(&mut self, origin: &str, reason: impl Into<String>) {
        if self.report.skipped.len() < 100_000 {
            self.report.skipped.push(SkippedTemplate {
                origin: origin.to_owned(),
                reason: reason.into(),
            });
        }
    }

    /// Adds one template. Returns the number of shapes indexed; a template that cannot be
    /// used is recorded in the report and `Err` returns the reason.
    pub fn add_yaml(&mut self, origin: &str, text: &str) -> Result<usize, String> {
        let r = self.add_inner(origin, text);
        if let Err(reason) = &r {
            self.skip(origin, reason.clone());
        }
        r
    }

    fn add_inner(&mut self, origin: &str, text: &str) -> Result<usize, String> {
        if text.len() > self.limits.max_template_file_bytes {
            return Err(format!(
                "file is {} bytes, the limit is {}",
                text.len(),
                self.limits.max_template_file_bytes
            ));
        }
        let v: Value = serde_yaml_ng::from_str(text).map_err(|e| format!("not YAML: {e}"))?;
        let id = s(v.get("id")).ok_or("missing `id`")?;
        if self.ids.contains(&id) {
            return Err(format!("duplicate template id `{id}`"));
        }
        let info = v.get("info");
        let class = info.and_then(|i| i.get("classification"));
        let mut vulns: Vec<String> = Vec::new();
        for c in str_list(class.and_then(|c| c.get("cve-id")), 32) {
            let n = normalize_vuln_id(&c);
            if is_cve(&n) && !vulns.contains(&n) {
                vulns.push(n);
            }
        }
        let id_norm = normalize_vuln_id(&id);
        if is_cve(&id_norm) && !vulns.contains(&id_norm) {
            vulns.push(id_norm);
        }
        let meta = info.and_then(|i| i.get("metadata"));
        let product = match (
            s(meta.and_then(|m| m.get("vendor"))),
            s(meta.and_then(|m| m.get("product"))),
        ) {
            (Some(vd), Some(p)) => Some(format!("{vd} {p}")),
            (None, Some(p)) => Some(p),
            _ => None,
        };
        let template_no = u32::try_from(self.templates.len()).unwrap_or(u32::MAX);
        let tinfo = TemplateInfo {
            id: id.clone(),
            name: s(info.and_then(|i| i.get("name"))),
            severity: s(info.and_then(|i| i.get("severity"))),
            vulns,
            cwe: str_list(class.and_then(|c| c.get("cwe-id")), 16),
            product,
            references: str_list(info.and_then(|i| i.get("reference")), 32),
            tags: str_list(info.and_then(|i| i.get("tags")), 64),
            origin: origin.to_owned(),
        };
        let (vars, partial) = variables(&v);
        let max_shapes = self.limits.max_shapes_per_template.max(1);
        let mut shapes = Shapes {
            http: Vec::new(),
            net: Vec::new(),
            generic: 0,
            max: max_shapes,
            marked: false,
            logs_in: false,
            requests: 0,
            sends_more: false,
        };
        let self_contained = s(v.get("self-contained")).is_some_and(|b| b == "true");
        let mut fixed_hosts = 0usize;
        let blocks = [v.get("http"), v.get("requests")];
        for block in blocks.into_iter().flatten() {
            let Value::Sequence(reqs) = block else {
                continue;
            };
            for req in reqs.iter().take(64) {
                let payloads = self.payloads(req);
                let sub = Subst {
                    vars: &vars,
                    partial: &partial,
                    payloads: &payloads,
                    max: max_shapes,
                };
                let mut reqs_here: Vec<RawReq> = Vec::new();
                let style = if req.get("raw").is_none() {
                    Style::Url
                } else if s(req.get("unsafe")).is_some_and(|b| b == "true") {
                    Style::Unsafe
                } else {
                    Style::Raw
                };
                if let Some(Value::Sequence(raws)) = req.get("raw") {
                    for r in raws.iter().take(max_shapes) {
                        if let Some(parsed) = s(Some(r)).as_deref().and_then(parse_raw_request) {
                            reqs_here.push(parsed);
                        }
                    }
                } else {
                    let method = s(req.get("method")).unwrap_or_else(|| "GET".into());
                    let mut headers = Vec::new();
                    if let Some(Value::Mapping(h)) = req.get("headers") {
                        for (k, val) in h.iter().take(64) {
                            if let (Some(k), Some(val)) = (s(Some(k)), s(Some(val))) {
                                headers.push((k, val));
                            }
                        }
                    }
                    let body = s(req.get("body")).unwrap_or_default();
                    for p in str_list_whole(req.get("path"), 64) {
                        reqs_here.push(RawReq {
                            method: method.clone(),
                            target: p,
                            headers: headers.clone(),
                            body: body.clone(),
                        });
                    }
                }
                shapes.requests += if style == Style::Url {
                    usize::from(!reqs_here.is_empty())
                } else {
                    reqs_here.len()
                };
                shapes.sends_more |= reqs_here.iter().any(|r| !self.opens_a_page(r));
                for mut rr in reqs_here {
                    if self_contained && fixed_host(&rr.target) {
                        fixed_hosts += 1;
                        continue;
                    }
                    if style == Style::Raw {
                        rr.target = first_word(&rr.target).to_owned();
                    }
                    if style != Style::Unsafe {
                        // nuclei 3.11.1 sends the body whole, with a `Content-Length`.
                        rr.headers.retain(|(n, v)| {
                            !(n.eq_ignore_ascii_case("transfer-encoding")
                                && v.to_ascii_lowercase().contains("chunked"))
                        });
                    }
                    self.http_shapes_for(&rr, style, &sub, template_no, &mut shapes);
                }
            }
        }
        if let Some(Value::Sequence(blocks)) = v.get("headless") {
            self.headless_shapes(blocks, (&vars, &partial), template_no, &mut shapes);
        }
        for key in ["network", "tcp"] {
            let Some(Value::Sequence(blocks)) = v.get(key) else {
                continue;
            };
            for b in blocks.iter().take(32) {
                self.network_shapes(b, &vars, template_no, &mut shapes);
            }
        }
        let Shapes {
            http: mut http_shapes,
            net: net_shapes,
            generic: generic_dropped,
            marked,
            logs_in,
            requests,
            sends_more,
            ..
        } = shapes;
        // A script or another protocol does part of the check, read or not.
        let other_steps = [
            "headless",
            "network",
            "tcp",
            "javascript",
            "code",
            "dns",
            "file",
            "ssl",
            "websocket",
            "flow",
        ]
        .iter()
        .any(|key| v.get(*key).is_some());
        // A version comparison reads which release answers: the request is how anybody
        // opens the page, and the check is in what comes back.
        let version_check = text.contains("compare_versions");
        let whole_check =
            requests == 1 && !sends_more && !marked && !logs_in && !other_steps && !version_check;
        for shape in &mut http_shapes {
            shape.template_marked = marked;
            shape.template_logs_in = logs_in;
            shape.whole_check = whole_check;
        }
        if http_shapes.is_empty() && net_shapes.is_empty() {
            return Err(if generic_dropped > 0 {
                format!("no distinctive request shape ({generic_dropped} generic shapes dropped)")
            } else if fixed_hosts > 0 {
                "self-contained requests to a fixed third-party host".to_owned()
            } else {
                "no supported request (http, requests, headless, network or tcp)".to_owned()
            });
        }
        let n = http_shapes.len() + net_shapes.len();
        self.report.loaded += 1;
        self.report.http_shapes += http_shapes.len();
        self.report.network_shapes += net_shapes.len();
        self.ids.insert(id);
        self.templates.push(tinfo);
        self.http.extend(http_shapes);
        self.net.extend(net_shapes);
        Ok(n)
    }

    /// What the headers of a request must show: the constant parts of each value (for a
    /// cookie, of each pair), or only the presence of a header of the template's own.
    fn header_markers(&self, rr: &RawReq, literal: &Subst<'_>) -> Vec<HeaderMarker> {
        let listed =
            |list: &[String], name: &str| list.iter().any(|g| g.eq_ignore_ascii_case(name));
        let mut out: Vec<HeaderMarker> = Vec::new();
        for (name, value) in &rr.headers {
            let name = name.to_ascii_lowercase();
            if name.contains("{{") || listed(&self.cfg.ignored_headers, &name) {
                continue;
            }
            let pieces: Vec<&str> = if name == "cookie" {
                value.split(';').map(str::trim).collect()
            } else {
                // Spaces around a value are not part of it on the wire.
                vec![value.trim()]
            };
            for piece in pieces {
                let toks = tokenize(piece, literal)
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let marked =
                    literals(&toks).any(|(l, _)| has_mark(l, Place::Line, &self.cfg.payload_marks));
                let mut lits: Vec<(Vec<u8>, Open)> = literals(&toks)
                    .filter(|(l, _)| l.len() >= 3)
                    .map(|(l, open)| (l.to_vec(), open))
                    .collect();
                lits.sort_by_key(|(l, _)| std::cmp::Reverse(l.len()));
                lits.truncate(3);
                if lits.is_empty() && listed(&self.cfg.generic_headers, &name) {
                    continue;
                }
                let marker = HeaderMarker {
                    name: name.clone(),
                    lits,
                    marked,
                    identifying: false,
                    names: false,
                };
                if !out.contains(&marker) && out.len() < 32 {
                    out.push(marker);
                }
            }
        }
        out
    }

    /// Whether a request is what a browser sends when it opens the address: `GET` or `HEAD`,
    /// no body, and no header of the template's own.
    fn opens_a_page(&self, rr: &RawReq) -> bool {
        (rr.method.eq_ignore_ascii_case("GET") || rr.method.eq_ignore_ascii_case("HEAD"))
            && rr.body.trim().is_empty()
            && rr.headers.iter().all(|(name, _)| {
                self.cfg
                    .generic_headers
                    .iter()
                    .chain(&self.cfg.ignored_headers)
                    .any(|h| h.eq_ignore_ascii_case(name))
            })
    }

    /// Shapes of one request: its target variants combined with its body variants (a login
    /// sent with each pair of a credential list), within the template's shape budget.
    fn http_shapes_for(
        &self,
        rr: &RawReq,
        style: Style,
        sub: &Subst<'_>,
        template: u32,
        out: &mut Shapes,
    ) {
        // Header markers are what is constant whatever the payloads.
        let none = Payloads::new();
        let literal = Subst {
            vars: sub.vars,
            partial: sub.partial,
            payloads: &none,
            max: 1,
        };
        let headers = self.header_markers(rr, &literal);
        let method = rr.method.to_ascii_uppercase();
        let targets = tokenize(&rr.target, sub);
        let marks = &self.cfg.payload_marks;
        let place = Place::of_body(&rr.body);
        // Marks in any literal, however short: the template then sends an exploit somewhere.
        let marked_body = std::cell::Cell::new(false);
        let markers_of = |toks: Vec<Tok>| -> Vec<BodyMarker> {
            let mut m: Vec<(Vec<u8>, Open)> = literals(&toks)
                .filter_map(|(l, open)| {
                    // The engine ends the lines of a body with CR LF, or not.
                    let mut l = l.to_vec();
                    l.retain(|b| *b != b'\r');
                    if has_mark(&l, place, marks) {
                        marked_body.set(true);
                    }
                    (l.len() >= self.cfg.min_body_marker).then_some((l, open))
                })
                .collect();
            m.sort_by_key(|(b, _)| std::cmp::Reverse(b.len()));
            m.truncate(MAX_BODY_MARKERS);
            m.into_iter()
                .map(|(lit, open)| BodyMarker {
                    marked: has_mark(&lit, place, marks),
                    lit,
                    open,
                    identifying: false,
                    names: false,
                })
                .collect()
        };
        let expanded = tokenize(
            &rr.body,
            &Subst {
                vars: sub.vars,
                partial: sub.partial,
                payloads: sub.payloads,
                max: out.max,
            },
        );
        // A list too long to expand leaves `OneOf`, which no marker is taken from: then, and
        // when the combinations exceed the budget, only the constant parts are markers.
        let mut bodies: Vec<Vec<BodyMarker>> =
            if targets.len().saturating_mul(expanded.len()) <= out.max {
                expanded.into_iter().map(markers_of).collect()
            } else {
                tokenize(&rr.body, &literal)
                    .into_iter()
                    .map(markers_of)
                    .collect()
            };
        bodies.sort_by(|a, b| a.iter().map(|m| &m.lit).cmp(b.iter().map(|m| &m.lit)));
        bodies.dedup();
        let fields = &self.cfg.credential_fields;
        let basic = |v: &str| {
            let scheme = v.split_whitespace().next().unwrap_or_default();
            ["basic", "digest", "ntlm", "negotiate"]
                .iter()
                .any(|s| scheme.eq_ignore_ascii_case(s))
        };
        let query = rr.target.split_once('?').map_or("", |(_, q)| q);
        let login = sends_credential(&rr.body, fields)
            || sends_credential(query, fields)
            || rr.headers.iter().any(|(n, v)| {
                if n.eq_ignore_ascii_case("authorization") {
                    basic(v)
                } else {
                    sends_credential(v, fields)
                }
            });
        out.logs_in |= login;
        out.marked |= marked_body.get() || headers.iter().any(|h| h.marked);
        for raw in targets {
            let raw = match style {
                Style::Url => cut_at(raw, |b| b == b'#'),
                Style::Raw => cut_at(raw, |b| b == b'#' || b.is_ascii_whitespace()),
                Style::Unsafe => raw,
            };
            // Targets written without a leading placeholder are origin-form: anchored.
            let mut raw = raw;
            if let Some(Tok::Lit(l)) = raw.first_mut() {
                let stripped = origin_form(l).to_vec();
                *l = stripped;
            }
            if style != Style::Unsafe {
                raw = escape_bad_path(raw);
            }
            let raw = canonical_target(raw);
            let target_marked = target_is_marked(&raw, marks);
            out.marked |= target_marked;
            for bodies in &bodies {
                if out.full() {
                    return;
                }
                // Without anything else to go by, a generic target is not worth a shape.
                if headers.is_empty()
                    && bodies.is_empty()
                    && !keep_strong_items(&mut raw.clone(), self.cfg.strong_path_literal)
                {
                    out.generic += 1;
                    continue;
                }
                let describe = format!("{method} {}", toks_to_string(&raw));
                let shape = HttpShape {
                    template,
                    method: method.clone(),
                    raw: raw.clone(),
                    decoded: Vec::new(),
                    strong: false,
                    whole: false,
                    target_marked,
                    login,
                    generic_read: false,
                    half_encoded: false,
                    template_marked: false,
                    template_logs_in: false,
                    whole_check: false,
                    headers: headers.clone(),
                    bodies: bodies.clone(),
                    describe,
                };
                if !out.http.iter().any(|h| h.same(&shape)) {
                    out.http.push(shape);
                }
            }
        }
    }

    /// The pages a browser template opens (`navigate` steps), as `GET` shapes.
    fn headless_shapes(
        &self,
        blocks: &[Value],
        (vars, partial): (&dsl::Vars, &Partial),
        template: u32,
        out: &mut Shapes,
    ) {
        let none = Payloads::new();
        let sub = Subst {
            vars,
            partial,
            payloads: &none,
            max: 1,
        };
        for b in blocks.iter().take(32) {
            let Some(Value::Sequence(steps)) = b.get("steps") else {
                continue;
            };
            for step in steps.iter().take(64) {
                if s(step.get("action")).as_deref() != Some("navigate") {
                    continue;
                }
                let Some(url) = s(step.get("args").and_then(|a| a.get("url"))) else {
                    continue;
                };
                let rr = RawReq {
                    method: "GET".into(),
                    target: url,
                    headers: Vec::new(),
                    body: String::new(),
                };
                self.http_shapes_for(&rr, Style::Url, &sub, template, out);
            }
        }
    }

    /// Markers of the inputs of one network block.
    fn network_shapes(&self, b: &Value, vars: &dsl::Vars, template: u32, out: &mut Shapes) {
        let Some(Value::Sequence(inputs)) = b.get("inputs") else {
            return;
        };
        for inp in inputs.iter().take(32) {
            let Some(data) = s(inp.get("data")) else {
                continue;
            };
            let is_hex = s(inp.get("type")).is_some_and(|t| t.eq_ignore_ascii_case("hex"));
            let markers: Vec<Vec<u8>> = if is_hex {
                let hex = if data.contains("{{") {
                    let toks = tokenize(
                        &data,
                        &Subst {
                            vars,
                            partial: &NO_PARTIAL,
                            payloads: &Payloads::new(),
                            max: 1,
                        },
                    );
                    match toks.into_iter().next().unwrap_or_default().as_slice() {
                        [Tok::Lit(l)] => l.clone(),
                        _ => continue,
                    }
                } else {
                    data.into_bytes()
                };
                dsl::unhex(&hex)
                    .into_iter()
                    .filter(|b| b.len() >= self.cfg.min_payload_marker)
                    .collect()
            } else {
                text_markers(&data, vars, self.cfg.min_payload_marker)
            };
            // Markers of one byte value (padding) identify nothing.
            let markers: Vec<Vec<u8>> = markers
                .into_iter()
                .filter(|m| m.iter().any(|b| Some(b) != m.first()))
                .collect();
            if !markers.is_empty() && !out.full() {
                out.net.push(NetShape { template, markers });
            }
        }
    }

    /// Reads every `.yaml` / `.yml` file under `dir` (recursively, symlinks not followed,
    /// bounded by the limits). Unusable files are recorded in the report.
    pub fn add_dir(&mut self, dir: &Path) -> std::io::Result<()> {
        if self.root.is_none() {
            self.root = Some(dir.to_path_buf());
        }
        self.walk(dir, 0)
    }

    fn walk(&mut self, dir: &Path, depth: usize) -> std::io::Result<()> {
        if depth > self.limits.max_template_dir_depth {
            return Ok(());
        }
        let mut entries: Vec<_> = std::fs::read_dir(dir)?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .collect();
        entries.sort();
        for p in entries {
            if self.files_read >= self.limits.max_template_files {
                self.skip(&p.display().to_string(), "template file limit reached");
                return Ok(());
            }
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.is_dir() {
                self.walk(&p, depth + 1)?;
                continue;
            }
            if !meta.is_file()
                || !p
                    .extension()
                    .and_then(|x| x.to_str())
                    .is_some_and(|x| x == "yaml" || x == "yml")
            {
                continue;
            }
            self.files_read += 1;
            let origin = p.display().to_string();
            if meta.len() > self.limits.max_template_file_bytes as u64 {
                self.skip(&origin, format!("file is {} bytes", meta.len()));
                continue;
            }
            match std::fs::read_to_string(&p) {
                Ok(text) => {
                    let _ = self.add_yaml(&origin, &text);
                }
                Err(e) => self.skip(&origin, format!("cannot read: {e}")),
            }
        }
        Ok(())
    }

    /// Decides what in each shape identifies its template, which needs all the templates:
    /// a target, a word, a header value or a body value that more than `max_labels` of them
    /// use identifies none. Shapes left with nothing that does are dropped, as are steps of a
    /// session (see [`TemplateIndexBuilder::build`]). Then decides what of each shape is
    /// evidence of the check itself.
    fn identify(&mut self) {
        let mut targets = Seen::default();
        let mut values = Seen::default();
        let mut headers = Seen::default();
        let mut header_names = Seen::default();
        let mut together = Postings::default();
        let header_key = |h: &HeaderMarker| -> Vec<u8> {
            let mut key = h.name.clone().into_bytes();
            for (l, _) in &h.lits {
                key.push(0);
                key.extend_from_slice(l);
            }
            key
        };
        for sh in &self.http {
            targets.add(target_key(&sh.method, &sh.raw), sh.template);
            let in_list = sh.raw.iter().flat_map(|t| match t {
                Tok::OneOf(alt) => alt.items(),
                Tok::Lit(_) | Tok::Wild | Tok::Base => &[],
            });
            let in_target =
                literals(&sh.raw).chain(in_list.map(|i| (i.as_slice(), Open::default())));
            let in_headers = sh
                .headers
                .iter()
                .flat_map(|h| h.lits.iter().map(|(l, o)| (l.as_slice(), *o)));
            let in_body = sh.bodies.iter().map(|m| (m.lit.as_slice(), m.open));
            for (lit, open) in in_target.chain(in_headers).chain(in_body) {
                for word in value_words(lit, open) {
                    values.add(word, sh.template);
                }
                for word in all_words(lit) {
                    together.add(word, sh.template);
                }
            }
            for h in &sh.headers {
                headers.add(header_key(h), sh.template);
                header_names.add(h.name.clone().into_bytes(), sh.template);
            }
        }
        let cfg = &self.cfg;
        // A value identifies when it is long enough and rare enough.
        let rare_value = |w: &[u8]| {
            alnum(w) >= cfg.min_identifying_value && values.templates(w) <= cfg.max_labels
        };
        let identifies =
            |lit: &[u8], open: Open| value_words(lit, open).iter().any(|w| rare_value(w));
        // The same for the passwords a log-in sends: what else it sends, any client may.
        let own_password = |lit: &[u8], open: Open| {
            credential_values(lit, open, &cfg.credential_fields)
                .iter()
                .any(|w| rare_value(w))
        };
        let generic = |name: &str| {
            cfg.generic_headers
                .iter()
                .any(|g| g.eq_ignore_ascii_case(name))
        };
        // A target names a template by a word of its own that few templates have.
        let own_word = |lit: &[u8], open: Open| {
            value_words(lit, open)
                .iter()
                .any(|w| alnum(w) >= 3 && values.templates(w) <= cfg.max_labels)
        };
        let names_it = |toks: &[Tok]| {
            literals(toks).any(|(l, open)| own_word(l, open))
                || toks.iter().any(|t| match t {
                    Tok::OneOf(alt) => alt.items.iter().all(|i| own_word(i, Open::default())),
                    Tok::Lit(_) | Tok::Wild | Tok::Base => false,
                })
        };
        // A request that carries an exploit is told by all it says at once: each part may be
        // common (`alert(document.domain)`, `/cms/content/list`) while few templates send
        // them together.
        let together_few = |sh: &HttpShape| {
            let in_target = sh.raw.iter().filter_map(|t| match t {
                Tok::Lit(l) => Some(l.as_slice()),
                Tok::Wild | Tok::Base | Tok::OneOf(_) => None,
            });
            let in_headers = sh
                .headers
                .iter()
                .flat_map(|h| h.lits.iter().map(|(l, _)| l.as_slice()));
            let in_body = sh.bodies.iter().map(|m| m.lit.as_slice());
            let words: HashSet<Vec<u8>> = in_target
                .chain(in_headers)
                .chain(in_body)
                .flat_map(all_words)
                .collect();
            !together.shared_by_more_than(&words, cfg.max_labels)
        };
        self.http.retain_mut(|sh| {
            let marked = sh.target_marked
                || sh.headers.iter().any(|h| h.marked)
                || sh.bodies.iter().any(|m| m.marked);
            // A request that sends a password and no exploit is a log-in.
            let login = sh.login && !marked;
            // Only the target and what every client sends: a page is fetched.
            let fetch = sh.bodies.is_empty()
                && sh
                    .headers
                    .iter()
                    .all(|h| h.lits.is_empty() || generic(&h.name));
            // In a template that logs in, a page that is fetched is a step of the session.
            if sh.template_logs_in && !sh.login && !marked && fetch {
                return false;
            }
            sh.headers.retain_mut(|h| {
                let own = h.lits.iter().any(|(l, o)| identifies(l, *o));
                if generic(&h.name) {
                    // What every client sends is required only when it is the template's own.
                    let rare = headers.templates(&header_key(h)) <= cfg.max_labels;
                    h.identifying = h.marked && own;
                    h.marked || rare
                } else {
                    // A private (`x-`) header few templates know, with a constant in its value,
                    // is also the template's own, however short the constant is. Standard
                    // names that few templates set (`range`, `expect`) are not: clients do.
                    let own_name = h.name.starts_with("x-")
                        && header_names.templates(h.name.as_bytes()) <= cfg.max_labels;
                    // Of a log-in, only the credential in `Authorization` counts.
                    h.identifying = !h.lits.is_empty()
                        && if login {
                            h.name == "authorization" && own
                        } else {
                            own_name || own
                        };
                    true
                }
            });
            for m in &mut sh.bodies {
                m.identifying = if login {
                    own_password(&m.lit, m.open)
                } else {
                    identifies(&m.lit, m.open)
                };
            }
            if sh.headers.is_empty()
                && sh.bodies.is_empty()
                && !keep_strong_items(&mut sh.raw, cfg.strong_path_literal)
            {
                return false;
            }
            if !marked && fetch && fetches_random_file(&sh.raw) {
                return false;
            }
            let exploit = marked && together_few(sh);
            sh.half_encoded = target_literals(&sh.raw).any(|l| dot_segments(l).1);
            sh.strong = distinctive_alnum(&sh.raw) >= cfg.strong_path_literal
                && targets.templates(&target_key(&sh.method, &sh.raw)) <= cfg.max_labels
                && if login {
                    literals(&sh.raw).any(|(l, o)| own_password(l, o))
                } else {
                    // The long path of a directory that ends in an unknown name is not its
                    // own: only words that are whole are.
                    exploit
                        || sh.half_encoded
                        || names_it(&sh.raw)
                        || (!path_has_wildcard(&sh.raw)
                            && distinctive_alnum(&sh.raw) >= cfg.long_path_literal)
                };
            // A page that other templates ask for too is one any client fingerprinting the
            // product loads.
            sh.whole_check &= targets.templates(&target_key(&sh.method, &sh.raw)) <= 1;
            // A header value of its own tells the check apart whatever the target reads.
            sh.generic_read = !sh.headers.iter().any(|h| h.identifying)
                && generic_traversal(sh, |w| {
                    let word = HashSet::from([w.to_vec()]);
                    !together.shared_by_more_than(&word, cfg.max_labels)
                });
            sh.decoded = decode_toks(&sh.raw);
            sh.whole =
                exploit && (sh.headers.iter().any(|h| !h.lits.is_empty()) || !sh.bodies.is_empty());
            // What names the vulnerability: an exploit; and, when the template sends none,
            // a value of its own that a header or the body holds. A target alone never does:
            // any browser can be sent to any page.
            for h in &mut sh.headers {
                h.names = h.marked || (!sh.template_marked && h.identifying);
            }
            for m in &mut sh.bodies {
                m.names = m.marked || (!sh.template_marked && m.identifying);
            }
            sh.strong
                || sh.whole
                || sh.headers.iter().any(|h| h.identifying)
                || sh.bodies.iter().any(|m| m.identifying)
        });
    }

    /// Forgets the templates that have no shape left and reports them.
    fn drop_unused(&mut self) {
        let used: HashSet<u32> = self
            .http
            .iter()
            .map(|s| s.template)
            .chain(self.net.iter().map(|s| s.template))
            .collect();
        let mut renumbered: HashMap<u32, u32> = HashMap::new();
        for (old, info) in std::mem::take(&mut self.templates).into_iter().enumerate() {
            let old = u32::try_from(old).unwrap_or(u32::MAX);
            if used.contains(&old) {
                let new = u32::try_from(self.templates.len()).unwrap_or(u32::MAX);
                renumbered.insert(old, new);
                self.templates.push(info);
            } else {
                self.skip(
                    &info.origin,
                    "no identifying request: every target and value it sends is common",
                );
            }
        }
        for shape in &mut self.http {
            shape.template = renumbered.get(&shape.template).copied().unwrap_or(u32::MAX);
        }
        for shape in &mut self.net {
            shape.template = renumbered.get(&shape.template).copied().unwrap_or(u32::MAX);
        }
        self.report.loaded = self.templates.len();
        self.report.http_shapes = self.http.len();
        self.report.network_shapes = self.net.len();
    }

    /// Builds the index and returns it with the load report.
    pub fn build(mut self) -> (TemplateIndex, TemplateLoadReport) {
        self.identify();
        self.drop_unused();
        let build_ac = |pats: &[Vec<u8>]| -> Option<AhoCorasick> {
            if pats.is_empty() {
                return None;
            }
            match AhoCorasickBuilder::new()
                .match_kind(MatchKind::Standard)
                .ascii_case_insensitive(true)
                .build(pats)
            {
                Ok(ac) => Some(ac),
                Err(e) => {
                    tracing::warn!(error = %e, patterns = pats.len(), "template prefilter not built; anchored shapes disabled");
                    None
                }
            }
        };
        let mut lits: BTreeMap<Vec<u8>, Vec<u32>> = BTreeMap::new();
        let mut unanchored = Vec::new();
        for (i, sh) in self.http.iter().enumerate() {
            let i = u32::try_from(i).unwrap_or(u32::MAX);
            let a = longest_lit(&sh.raw).filter(|l| l.len() >= 3);
            let b = longest_lit(&sh.decoded).filter(|l| l.len() >= 3);
            let anchors: Option<Vec<&[u8]>> = match (a, b) {
                (Some(a), Some(b)) => Some(vec![a, b]),
                // Only a payload list is distinctive: any of its items anchors the shape.
                _ => sh.raw.iter().chain(&sh.decoded).find_map(|t| match t {
                    Tok::OneOf(alt) if alt.items.iter().all(|i| i.len() >= 3) => Some(
                        sh.raw
                            .iter()
                            .chain(&sh.decoded)
                            .filter_map(|t| match t {
                                Tok::OneOf(a) => Some(a.items.iter().map(Vec::as_slice)),
                                _ => None,
                            })
                            .flatten()
                            .collect(),
                    ),
                    _ => None,
                }),
            };
            match anchors {
                Some(anchors) => {
                    for l in anchors {
                        let e = lits.entry(l.to_ascii_lowercase()).or_default();
                        if e.last() != Some(&i) {
                            e.push(i);
                        }
                    }
                }
                None => unanchored.push(i),
            }
        }
        let (pats, shapes): (Vec<Vec<u8>>, Vec<Vec<u32>>) = lits.into_iter().unzip();
        let mut net_lits: BTreeMap<Vec<u8>, Vec<u32>> = BTreeMap::new();
        for (i, sh) in self.net.iter().enumerate() {
            let i = u32::try_from(i).unwrap_or(u32::MAX);
            if let Some(m) = sh.markers.iter().max_by_key(|m| m.len()) {
                net_lits.entry(m.to_ascii_lowercase()).or_default().push(i);
            }
        }
        let (net_pats, net_shapes): (Vec<Vec<u8>>, Vec<Vec<u32>>) = net_lits.into_iter().unzip();
        let index = TemplateIndex {
            http_ac: build_ac(&pats),
            http_pattern_shapes: shapes,
            http_unanchored: unanchored,
            net_ac: build_ac(&net_pats),
            net_pattern_shapes: net_shapes,
            cfg: self.cfg,
            max_body_bytes: self.limits.max_body_bytes,
            max_target_bytes: self.limits.max_value_len,
            templates: self.templates,
            http: self.http,
            net: self.net,
        };
        tracing::debug!(
            loaded = self.report.loaded,
            http_shapes = self.report.http_shapes,
            network_shapes = self.report.network_shapes,
            skipped = self.report.skipped.len(),
            "template index built"
        );
        (index, self.report)
    }
}

impl TemplateIndex {
    /// Templates indexed.
    pub fn templates(&self) -> &[TemplateInfo] {
        &self.templates
    }

    /// Contributions for every template whose request shape the observation matches (one
    /// per template, best shape).
    pub fn match_observation(&self, obs: &Observation) -> Vec<Contribution> {
        let mut best: BTreeMap<u32, Hit> = BTreeMap::new();
        if let Some(http) = &obs.http {
            let body = http
                .body_prefix
                .get(..http.body_prefix.len().min(self.max_body_bytes))
                .unwrap_or_default();
            // The work per shape grows with the target, which the sender chooses.
            let target = origin_form(&http.target);
            let target = target
                .get(..target.len().min(self.max_target_bytes))
                .unwrap_or_default();
            let raw = canonical_bytes(target);
            let raw = raw.as_slice();
            let decoded = url_decode(raw, usize::MAX);
            // Found once here, not per candidate shape.
            let (raw_base, decoded_base) = (base_reach(raw), base_reach(&decoded));
            let half_encoded = dot_segments(raw).1;
            let body: std::borrow::Cow<'_, [u8]> = if body.contains(&b'\r') {
                body.iter().copied().filter(|b| *b != b'\r').collect()
            } else {
                body.into()
            };
            let mut cands: Vec<u32> = self.http_unanchored.clone();
            if let Some(ac) = &self.http_ac {
                for hay in [raw, decoded.as_slice()] {
                    for m in ac.find_overlapping_iter(hay) {
                        if let Some(list) = self.http_pattern_shapes.get(m.pattern().as_usize()) {
                            cands.extend_from_slice(list);
                        }
                    }
                }
            }
            cands.sort_unstable();
            cands.dedup();
            for c in cands {
                let Some(sh) = self.http.get(c as usize) else {
                    continue;
                };
                if !sh.method.eq_ignore_ascii_case(&http.method) {
                    continue;
                }
                let mut specificity = if glob_match(&sh.raw, raw, raw_base) {
                    literal_len(&sh.raw)
                } else if glob_match(&sh.decoded, &decoded, decoded_base) {
                    literal_len(&sh.decoded)
                } else {
                    continue;
                };
                // All of what the template sends, or something that is its own.
                let mut matched: Vec<String> = Vec::new();
                let mut identified: Vec<String> = Vec::new();
                let mut incomplete = false;
                let mut evidence = sh.target_marked;
                for m in &sh.headers {
                    let found = http.headers.iter().any(|h| {
                        h.name.eq_ignore_ascii_case(&m.name)
                            && m.lits
                                .iter()
                                .all(|(l, _)| memmem::find(&h.value, l).is_some())
                    });
                    if found {
                        let named = format!("header {}", m.name);
                        specificity = m
                            .lits
                            .iter()
                            .fold(specificity.saturating_add(m.name.len()), |n, (l, _)| {
                                n.saturating_add(l.len())
                            });
                        evidence |= m.names;
                        if m.identifying {
                            identified.push(named);
                        } else {
                            matched.push(named);
                        }
                    }
                    incomplete |= !found;
                }
                for m in &sh.bodies {
                    if memmem::find(&body, &m.lit).is_some() {
                        let named = format!("body \"{}\"", String::from_utf8_lossy(&m.lit));
                        specificity = specificity.saturating_add(m.lit.len());
                        evidence |= m.names;
                        if m.identifying {
                            identified.push(named);
                        } else {
                            matched.push(named);
                        }
                    } else {
                        incomplete = true;
                    }
                }
                // A value of the template's own names it whatever else is missing; its parts
                // together, or its target, only when all it sends is there.
                let own = !identified.is_empty() || (sh.whole && !incomplete);
                if !own && (!sh.strong || incomplete) {
                    continue;
                }
                let mut conf = self.cfg.base_confidence;
                if own {
                    conf += self.cfg.marker_bonus;
                }
                // A template without a vulnerability number that sends an exploit claims as
                // much by its own name: the same holds for it. A template that is one fetch
                // sends nothing else to tell it by.
                let info = self.templates.get(sh.template as usize);
                // What any traversal list sends is nobody's vulnerability or product.
                let generic = sh.generic_read
                    && !(sh.half_encoded && half_encoded)
                    && info.is_some_and(|t| !t.vulns.is_empty() || t.product.is_some());
                let names = !generic
                    && (evidence
                        || sh.whole_check
                        || (!sh.template_marked && info.is_none_or(|t| t.vulns.is_empty())));
                let mut conf = conf.min(self.cfg.max_confidence);
                // Nothing but the URL: no header or body of the template's, and no exploit.
                if !own
                    && matched.is_empty()
                    && identified.is_empty()
                    && !sh.target_marked
                    && !sh.whole_check
                {
                    conf = conf.min(self.cfg.url_confidence);
                }
                identified.append(&mut matched);
                let mut why = if identified.is_empty() {
                    format!("request shape `{}` matched", sh.describe)
                } else {
                    format!(
                        "request shape `{}` matched with: {}",
                        sh.describe,
                        identified.join(", ")
                    )
                };
                if !names {
                    conf = conf.min(self.cfg.probe_confidence);
                    why.push_str(if generic {
                        "; a traversal to a well-known file that any client may send, so no \
                         vulnerability is named"
                    } else {
                        "; the request carries nothing of the check itself, so no \
                         vulnerability is named"
                    });
                }
                record(
                    &mut best,
                    sh.template,
                    Hit {
                        names,
                        confidence: conf,
                        specificity,
                        why,
                    },
                );
            }
        }
        let payload = obs
            .payload
            .get(..obs.payload.len().min(self.max_body_bytes))
            .unwrap_or_default();
        if !payload.is_empty()
            && let Some(ac) = &self.net_ac
        {
            let mut cands: Vec<u32> = Vec::new();
            for m in ac.find_overlapping_iter(payload) {
                if let Some(list) = self.net_pattern_shapes.get(m.pattern().as_usize()) {
                    cands.extend_from_slice(list);
                }
            }
            cands.sort_unstable();
            cands.dedup();
            for c in cands {
                let Some(sh) = self.net.get(c as usize) else {
                    continue;
                };
                if sh
                    .markers
                    .iter()
                    .all(|m| memmem::find(payload, m).is_some())
                {
                    let conf = (self.cfg.base_confidence + self.cfg.marker_bonus)
                        .min(self.cfg.max_confidence);
                    record(
                        &mut best,
                        sh.template,
                        Hit {
                            names: true,
                            confidence: conf,
                            specificity: sh.markers.iter().map(Vec::len).sum(),
                            why: "network payload markers matched".to_owned(),
                        },
                    );
                }
            }
        }
        let top = best.values().map(|h| h.specificity).max().unwrap_or(0);
        let ratio = self.cfg.min_specificity.clamp(0.0, 1.0);
        best.retain(|_, h| h.specificity as f64 >= top as f64 * ratio);
        if best.len() > self.cfg.max_labels {
            best.clear();
        }
        best.into_iter()
            .filter_map(|(t, hit)| {
                let (names, conf, why) = (hit.names, hit.confidence, hit.why);
                let info = self.templates.get(t as usize)?;
                let mut c = Contribution::new(SourceKind::ScannerTemplate, &info.id, conf);
                c.title.clone_from(&info.name);
                if names {
                    c.vulns.clone_from(&info.vulns);
                    c.product.clone_from(&info.product);
                }
                c.stage = Some(Stage::Check);
                c.techniques = self
                    .cfg
                    .techniques
                    .iter()
                    .filter(|t| valid_technique(t))
                    .cloned()
                    .collect();
                c.references.clone_from(&info.references);
                c.evidence.push(why);
                Some(c)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [`glob_match`] with what a base URL may cover of `s`.
    fn glob(t: &[Tok], s: &[u8]) -> bool {
        glob_match(t, s, base_reach(s))
    }

    fn toks(s: &str) -> Vec<Tok> {
        tokenize(
            s,
            &Subst {
                vars: &dsl::Vars::new(),
                partial: &NO_PARTIAL,
                payloads: &Payloads::new(),
                max: 8,
            },
        )
        .remove(0)
    }

    fn lists(items: &[(&str, &[&str])]) -> Payloads {
        items
            .iter()
            .map(|(k, v)| {
                let v = v.iter().map(|i| i.as_bytes().to_vec()).collect();
                ((*k).to_owned(), Arc::new(v))
            })
            .collect()
    }

    #[test]
    fn tokenizing() {
        assert_eq!(
            toks("{{BaseURL}}/a/{{randstr}}.php"),
            vec![
                Tok::Base,
                Tok::Lit(b"/a/".to_vec()),
                Tok::Wild,
                Tok::Lit(b".php".to_vec())
            ]
        );
        assert_eq!(toks("{{RootURL}}/x"), vec![Tok::Lit(b"/x".to_vec())]);
        assert_eq!(toks("/x{{"), vec![Tok::Lit(b"/x{{".to_vec())]);
    }

    #[test]
    fn payload_expansion_is_bounded() {
        let payloads = lists(&[("p", &["/a", "/b"])]);
        let sub = Subst {
            vars: &dsl::Vars::new(),
            partial: &NO_PARTIAL,
            payloads: &payloads,
            max: 8,
        };
        let v = tokenize("{{BaseURL}}{{p}}/x{{p}}", &sub);
        assert_eq!(v.len(), 4);
        let sub = Subst {
            vars: &dsl::Vars::new(),
            partial: &NO_PARTIAL,
            payloads: &payloads,
            max: 3,
        };
        // Past the budget the list stays one token that matches any of its items.
        let v = tokenize("/{{p}}{{p}}", &sub);
        assert_eq!(v.len(), 2);
        assert!(v.iter().all(|t| matches!(t.last(), Some(Tok::OneOf(_)))));
        assert!(glob(&v[0], b"//a/b"));
        assert!(!glob(&v[0], b"//c/b"));
    }

    #[test]
    fn helpers_are_evaluated_over_payloads() {
        let payloads = lists(&[("p", &["a b", "c"])]);
        let sub = Subst {
            vars: &dsl::Vars::new(),
            partial: &NO_PARTIAL,
            payloads: &payloads,
            max: 8,
        };
        let v = tokenize("/q={{url_encode(p)}}&x={{rand_int(1,2)}}", &sub);
        assert_eq!(v.len(), 2);
        assert!(glob(&v[0], b"/q=a%20b&x=17"));
        assert!(glob(&v[1], b"/q=c&x="));
        // A nested placeholder is not evaluated here.
        assert_eq!(
            toks("/{{url_encode('{{interactsh-url}}')}}"),
            vec![Tok::Lit(b"/".to_vec()), Tok::Wild]
        );
    }

    #[test]
    fn long_lists_are_never_cut() {
        assert!(
            Alt::new(
                (0..MAX_ALT_ITEMS + 1)
                    .map(|i| format!("{i}").into_bytes())
                    .collect()
            )
            .is_none()
        );
        assert!(Alt::new(vec![vec![b'a'; MAX_ALT_BYTES + 1]]).is_none());
        assert!(Alt::new(vec![Vec::new()]).is_none());
        // An item that is nothing stays an item.
        let alt = Tok::OneOf(Alt::new(vec![Vec::new(), b"boot/".to_vec()]).unwrap());
        let t = vec![Tok::Lit(b"/".to_vec()), alt, Tok::Lit(b"sys".to_vec())];
        assert!(glob(&t, b"/sys"));
        assert!(glob(&t, b"/boot/sys"));
        assert!(!glob(&t, b"/other/sys"));
    }

    #[test]
    fn one_of_matching() {
        let alt = Tok::OneOf(Alt::new(vec![b"/ab".to_vec(), b"/abc".to_vec()]).unwrap());
        let t = vec![alt.clone(), Tok::Lit(b"/z".to_vec())];
        assert!(glob(&t, b"/abc/z"));
        assert!(glob(&t, b"/ab/z"));
        assert!(!glob(&t, b"/x/ab/z"));
        let t = vec![Tok::Wild, alt, Tok::Wild, Tok::Lit(b"z".to_vec())];
        assert!(glob(&t, b"/pre/abc??z"));
        assert!(!glob(&t, b"/pre/abc??y"));
        // Many candidate positions stay bounded and the end of a long target is kept.
        let long = [b"/a".repeat(10_000), b"/abend".to_vec()].concat();
        assert!(glob(
            &[
                Tok::Wild,
                Tok::Lit(b"/a".to_vec()),
                Tok::Lit(b"bend".to_vec())
            ],
            &long
        ));
    }

    #[test]
    fn partly_constant_variables_keep_their_constant_parts() {
        let v: Value = serde_yaml_ng::from_str(
            "variables:\n  name: \"{{rand_base(8)}}.php\"\n  whole: \"{{randstr}}\"\n",
        )
        .unwrap();
        let (vars, partial) = variables(&v);
        assert!(vars.is_empty());
        assert!(!partial.contains_key("whole"));
        let toks = tokenize(
            "/uploads/{{name}}",
            &Subst {
                vars: &vars,
                partial: &partial,
                payloads: &Payloads::new(),
                max: 1,
            },
        );
        assert_eq!(
            toks,
            vec![vec![
                Tok::Lit(b"/uploads/".to_vec()),
                Tok::Wild,
                Tok::Lit(b".php".to_vec())
            ]]
        );
    }

    #[test]
    fn request_lines() {
        let line = |l: &str| request_line(l).map(|(m, t)| format!("{m} [{t}]"));
        assert_eq!(
            line("GET /a?q={{url_encode('x y')}} HTTP/1.1").as_deref(),
            Some("GET [/a?q={{url_encode('x y')}}]")
        );
        assert_eq!(
            line("GET /x' OR 1=1 HTTP/1.0").as_deref(),
            Some("GET [/x' OR 1=1]")
        );
        assert_eq!(line("POST /p").as_deref(), Some("POST [/p]"));
        // A version written twice, as templates of the public corpus do.
        assert_eq!(
            line("GET /p.txt HTTP/1.1 HTTP/1.1").as_deref(),
            Some("GET [/p.txt]")
        );
        assert_eq!(line("GET"), None);
        // What nuclei 3.11.1 sends of a target that holds spaces, unless the block is unsafe.
        assert_eq!(first_word("/rsh/r03?q=a b c"), "/rsh/r03?q=a");
        assert_eq!(
            first_word("/a?q={{url_encode('x y')}}&r=1 2"),
            "/a?q={{url_encode('x y')}}&r=1"
        );
        assert_eq!(first_word("/a/{{x"), "/a/{{x");
        assert!(fixed_host("https://api.example.com/user"));
        assert!(!fixed_host("http://{{Hostname}}/x"));
        assert!(!fixed_host("{{BaseURL}}/x"));
    }

    #[test]
    fn globbing() {
        let t = toks("{{BaseURL}}/a/{{x}}/b");
        assert!(glob(&t, b"/a/zz/b"));
        assert!(glob(&t, b"/base/a/zz/b"));
        // A base URL is a path: what stands in a query is not under it.
        assert!(!glob(&t, b"/base?u=/a/zz/b"));
        assert!(glob(&toks("{{BaseURL}}"), b"/base/"));
        assert!(!glob(&toks("{{BaseURL}}"), b"/base?x"));
        assert!(!glob(&t, b"/a/zz/b/c"));
        let t = toks("/a/{{x}}/b");
        assert!(!glob(&t, b"/base/a/zz/b"));
        assert!(glob(&t, b"/a//b"));
        let t = toks("/abc");
        assert!(glob(&t, b"/abc"));
        assert!(!glob(&t, b"/abcd"));
        let t = toks("/ab{{x}}ab");
        assert!(glob(&t, b"/abab"));
        assert!(!glob(&t, b"/ab"));
    }

    #[test]
    fn a_base_url_holds_no_traversal() {
        let reach = |s: &str| base_reach(s.as_bytes());
        for (s, end) in [
            ("/app/x", 6),
            ("/a/..b/x", 8),
            ("/a/.../x", 3),
            ("/a/../x", 3),
            ("/a/%2e%2E%2fx", 3),
            ("/a/.%2e/x", 3),
            ("/%252e%252e/x", 1),
            ("/a/..;/x", 3),
            ("/a/..%00/x", 3),
            ("/a/%00/x", 3),
            ("/a%00b", 2),
            ("/a//b", 3),
            ("/a%2f%2fb", 5),
            ("//a", 1),
            ("/a\\..\\b", 3),
            ("/a/..", 3),
            ("/a?u=/../x", 10),
        ] {
            assert_eq!(reach(s), end, "{s}");
        }
        let t = toks("{{BaseURL}}/b.conf");
        assert!(glob(&t, b"/app/b.conf"));
        assert!(glob(&t, b"//b.conf"));
        for s in ["/%00/b.conf", "/..%2f..%2fb.conf", "/a//c/b.conf"] {
            assert!(!glob(&t, s.as_bytes()), "{s}");
        }
    }

    #[test]
    fn dot_segments_are_read_as_written() {
        let kind = |s: &str| dot_segments(s.as_bytes());
        for s in [
            "/../x",
            "/%2e%2e/x",
            "..%2fx",
            "%252e%252e%252f",
            "f=a&g=....//x",
            "..\\x",
        ] {
            assert_eq!(kind(s), (true, false), "{s}");
        }
        for s in ["/.%2e/x", "/%2e./x"] {
            assert_eq!(kind(s), (false, true), "{s}");
        }
        for s in ["/a/..b", "/a..", "/./x", "/..;/x", "/%%32%65%%32%65/x"] {
            assert_eq!(kind(s), (false, false), "{s}");
        }
    }

    #[test]
    fn raw_requests_parse() {
        let r = parse_raw_request(
            "@timeout: 5s\nPOST /x?y=1 HTTP/1.1\nHost: {{Hostname}}\nX-T: v\n\nbody line\n",
        )
        .unwrap();
        assert_eq!(r.method, "POST");
        assert_eq!(r.target, "/x?y=1");
        assert_eq!(r.headers.len(), 2);
        assert_eq!(r.body, "body line");
        assert_eq!(origin_form(b"HTTP://h:80/p?q"), b"/p?q");
        assert_eq!(origin_form(b"https://h"), b"/");
    }
}
