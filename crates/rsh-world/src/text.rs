//! Text helpers and the template engine.
//!
//! # Template syntax
//!
//! * `{slot.path}` — replaced by the value of a slot (`from.given`, `org.name`). An unknown slot
//!   is an error, never an empty string: a template must not leave a hole an attacker can see.
//! * `[one|two|three]` — variation: one alternative is chosen by the world's generator.
//!   Alternatives may contain slots and further variations (nesting depth at most 8).
//! * `\{`, `\}`, `\[`, `\]`, `\|`, `\\` — literal characters.
//!
//! Templates are parsed once into a [`Template`] and rendered many times.

use std::collections::BTreeMap;

use crate::rng::Rng;

/// Longest template source accepted, in bytes.
pub const MAX_TEMPLATE_BYTES: usize = 64 * 1024;
/// Deepest nesting of variations.
pub const MAX_TEMPLATE_DEPTH: usize = 8;

/// Why a template is invalid or could not be rendered.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TemplateError {
    /// Larger than [`MAX_TEMPLATE_BYTES`].
    #[error("template longer than {MAX_TEMPLATE_BYTES} bytes")]
    TooLong,
    /// Variations nested deeper than [`MAX_TEMPLATE_DEPTH`].
    #[error("variations nested deeper than {MAX_TEMPLATE_DEPTH}")]
    TooDeep,
    /// A `{` or `[` is not closed, or a `}` / `]` has no opening.
    #[error("unbalanced `{0}` at byte {1}")]
    Unbalanced(char, usize),
    /// A slot name is empty or has characters outside `a-z0-9_.`.
    #[error("invalid slot name `{0}`")]
    BadSlot(String),
    /// The template refers to a slot the context does not define.
    #[error("unknown slot `{0}`")]
    UnknownSlot(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Node {
    Text(String),
    Slot(String),
    Choice(Vec<Vec<Node>>),
}

/// A parsed template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Template {
    nodes: Vec<Node>,
}

/// Slot values for rendering.
#[derive(Clone, Debug, Default)]
pub struct Slots {
    values: BTreeMap<String, String>,
}

impl Slots {
    /// Empty context.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets `name` to `value`.
    pub fn set(&mut self, name: impl Into<String>, value: impl Into<String>) -> &mut Self {
        self.values.insert(name.into(), value.into());
        self
    }

    /// Value of `name`.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }
}

impl Template {
    /// Parses a template.
    pub fn parse(src: &str) -> Result<Self, TemplateError> {
        if src.len() > MAX_TEMPLATE_BYTES {
            return Err(TemplateError::TooLong);
        }
        let chars: Vec<(usize, char)> = src.char_indices().collect();
        let mut pos = 0;
        let nodes = parse_seq(&chars, &mut pos, 0, false)?;
        if let Some(&(at, c)) = chars.get(pos) {
            return Err(TemplateError::Unbalanced(c, at));
        }
        Ok(Self { nodes })
    }

    /// Renders with the given slots, choosing variations with `rng`.
    pub fn render(&self, slots: &Slots, rng: &mut Rng) -> Result<String, TemplateError> {
        let mut out = String::new();
        render_seq(&self.nodes, slots, rng, &mut out)?;
        Ok(out)
    }

    /// Every slot name the template may use.
    pub fn slot_names(&self) -> Vec<String> {
        let mut names = Vec::new();
        collect_slots(&self.nodes, &mut names);
        names.sort();
        names.dedup();
        names
    }
}

fn collect_slots(nodes: &[Node], out: &mut Vec<String>) {
    for n in nodes {
        match n {
            Node::Text(_) => {}
            Node::Slot(s) => out.push(s.clone()),
            Node::Choice(alts) => {
                for a in alts {
                    collect_slots(a, out);
                }
            }
        }
    }
}

fn parse_seq(
    chars: &[(usize, char)],
    pos: &mut usize,
    depth: usize,
    in_choice: bool,
) -> Result<Vec<Node>, TemplateError> {
    if depth > MAX_TEMPLATE_DEPTH {
        return Err(TemplateError::TooDeep);
    }
    let mut nodes = Vec::new();
    let mut text = String::new();
    while let Some(&(at, c)) = chars.get(*pos) {
        match c {
            '\\' => {
                let next = chars.get(*pos + 1).map(|&(_, n)| n);
                match next {
                    Some(n @ ('{' | '}' | '[' | ']' | '|' | '\\')) => {
                        text.push(n);
                        *pos += 2;
                    }
                    _ => {
                        text.push('\\');
                        *pos += 1;
                    }
                }
            }
            '{' => {
                flush(&mut text, &mut nodes);
                let mut name = String::new();
                *pos += 1;
                loop {
                    match chars.get(*pos) {
                        Some(&(_, '}')) => {
                            *pos += 1;
                            break;
                        }
                        Some(&(_, ch)) => {
                            name.push(ch);
                            *pos += 1;
                            if name.len() > 128 {
                                return Err(TemplateError::BadSlot(name));
                            }
                        }
                        None => return Err(TemplateError::Unbalanced('{', at)),
                    }
                }
                if name.is_empty()
                    || !name.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.'
                    })
                {
                    return Err(TemplateError::BadSlot(name));
                }
                nodes.push(Node::Slot(name));
            }
            '[' => {
                flush(&mut text, &mut nodes);
                *pos += 1;
                let mut alts = Vec::new();
                loop {
                    let alt = parse_seq(chars, pos, depth + 1, true)?;
                    alts.push(alt);
                    match chars.get(*pos) {
                        Some(&(_, '|')) => *pos += 1,
                        Some(&(_, ']')) => {
                            *pos += 1;
                            break;
                        }
                        _ => return Err(TemplateError::Unbalanced('[', at)),
                    }
                }
                nodes.push(Node::Choice(alts));
            }
            '|' | ']' if in_choice => break,
            '}' | ']' => return Err(TemplateError::Unbalanced(c, at)),
            _ => {
                text.push(c);
                *pos += 1;
            }
        }
    }
    flush(&mut text, &mut nodes);
    Ok(nodes)
}

fn flush(text: &mut String, nodes: &mut Vec<Node>) {
    if !text.is_empty() {
        nodes.push(Node::Text(std::mem::take(text)));
    }
}

fn render_seq(
    nodes: &[Node],
    slots: &Slots,
    rng: &mut Rng,
    out: &mut String,
) -> Result<(), TemplateError> {
    for n in nodes {
        match n {
            Node::Text(t) => out.push_str(t),
            Node::Slot(name) => out.push_str(
                slots
                    .get(name)
                    .ok_or_else(|| TemplateError::UnknownSlot(name.clone()))?,
            ),
            Node::Choice(alts) => {
                if let Some(alt) = rng.pick(alts) {
                    render_seq(alt, slots, rng, out)?;
                }
            }
        }
    }
    Ok(())
}

/// Folds Latin letters with diacritics to ASCII (`é` → `e`, `ß` → `ss`, `Ø` → `O`) and drops
/// anything else that is not ASCII alphanumeric, `-`, `.` or `_`.
pub fn ascii_fold(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_') {
            out.push(c);
            continue;
        }
        let rep = match c {
            'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' | 'ă' | 'ą' => "a",
            'À' | 'Á' | 'Â' | 'Ã' | 'Ä' | 'Å' | 'Ā' | 'Ă' | 'Ą' => "A",
            'æ' => "ae",
            'Æ' => "AE",
            'ç' | 'ć' | 'č' | 'ĉ' | 'ċ' => "c",
            'Ç' | 'Ć' | 'Č' | 'Ĉ' | 'Ċ' => "C",
            'ď' | 'đ' => "d",
            'Ď' | 'Đ' => "D",
            'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ė' | 'ę' | 'ě' => "e",
            'È' | 'É' | 'Ê' | 'Ë' | 'Ē' | 'Ė' | 'Ę' | 'Ě' => "E",
            'ğ' | 'ģ' => "g",
            'Ğ' | 'Ģ' => "G",
            'ì' | 'í' | 'î' | 'ï' | 'ī' | 'į' | 'ı' => "i",
            'Ì' | 'Í' | 'Î' | 'Ï' | 'Ī' | 'Į' | 'İ' => "I",
            'ł' | 'ľ' | 'ļ' => "l",
            'Ł' | 'Ľ' | 'Ļ' => "L",
            'ñ' | 'ń' | 'ň' | 'ņ' => "n",
            'Ñ' | 'Ń' | 'Ň' | 'Ņ' => "N",
            'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' | 'ő' => "o",
            'Ò' | 'Ó' | 'Ô' | 'Õ' | 'Ö' | 'Ø' | 'Ō' | 'Ő' => "O",
            'œ' => "oe",
            'Œ' => "OE",
            'ř' | 'ŕ' => "r",
            'Ř' | 'Ŕ' => "R",
            'ś' | 'š' | 'ş' | 'ș' => "s",
            'Ś' | 'Š' | 'Ş' | 'Ș' => "S",
            'ß' => "ss",
            'ť' | 'ţ' | 'ț' => "t",
            'Ť' | 'Ţ' | 'Ț' => "T",
            'ù' | 'ú' | 'û' | 'ü' | 'ū' | 'ů' | 'ű' | 'ų' => "u",
            'Ù' | 'Ú' | 'Û' | 'Ü' | 'Ū' | 'Ů' | 'Ű' | 'Ų' => "U",
            'ý' | 'ÿ' => "y",
            'Ý' | 'Ÿ' => "Y",
            'ź' | 'ż' | 'ž' => "z",
            'Ź' | 'Ż' | 'Ž' => "Z",
            _ => "",
        };
        out.push_str(rep);
    }
    out
}

/// Lower-case ASCII letters and digits only (`Jean-Luc` → `jeanluc`).
pub fn alnum_lower(s: &str) -> String {
    ascii_fold(s)
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// A slug: lower-case ASCII letters, digits and single `-` (`Northwind Retail` →
/// `northwind-retail`).
pub fn slug(s: &str) -> String {
    let mut out = String::new();
    let mut dash = false;
    for c in ascii_fold(&s.replace([' ', '_', '.', '/', '\''], "-")).chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            dash = false;
        } else if c == '-' && !dash && !out.is_empty() {
            out.push('-');
            dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

/// Normalises text for leak and placeholder matching: ASCII-folded, lower-case, every run of
/// non-alphanumeric characters replaced by one space, padded with spaces at both ends so that
/// `" word "` matches whole words.
pub fn normalise_for_match(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push(' ');
    let mut space = true;
    for c in s.chars() {
        let folded = if c.is_ascii() {
            c.to_string()
        } else {
            ascii_fold(&c.to_string())
        };
        for f in folded.chars() {
            if f.is_ascii_alphanumeric() {
                out.push(f.to_ascii_lowercase());
                space = false;
            } else if !space {
                out.push(' ');
                space = true;
            }
        }
        if folded.is_empty() && !space {
            out.push(' ');
            space = true;
        }
    }
    if !space {
        out.push(' ');
    }
    out
}

/// Upper-cases the first character.
pub fn capitalise(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::Seed;

    #[test]
    fn templates_render() {
        let t = Template::parse("[Hi|Hello] {to.given}, see \\[draft\\] {doc}.").unwrap();
        let mut slots = Slots::new();
        slots.set("to.given", "Ana").set("doc", "Plan.docx");
        let mut rng = Seed(1).stream("t");
        let out = t.render(&slots, &mut rng).unwrap();
        assert!(
            out == "Hi Ana, see [draft] Plan.docx." || out == "Hello Ana, see [draft] Plan.docx."
        );
        assert_eq!(
            t.slot_names(),
            vec!["doc".to_owned(), "to.given".to_owned()]
        );
        let missing = Template::parse("{nope}").unwrap();
        assert_eq!(
            missing.render(&slots, &mut rng),
            Err(TemplateError::UnknownSlot("nope".into()))
        );
    }

    #[test]
    fn template_errors() {
        assert!(matches!(
            Template::parse("{a"),
            Err(TemplateError::Unbalanced('{', 0))
        ));
        assert!(matches!(
            Template::parse("[a|b"),
            Err(TemplateError::Unbalanced('[', 0))
        ));
        assert!(matches!(
            Template::parse("a]"),
            Err(TemplateError::Unbalanced(']', 1))
        ));
        assert!(matches!(
            Template::parse("{A}"),
            Err(TemplateError::BadSlot(_))
        ));
        assert!(matches!(
            Template::parse("{}"),
            Err(TemplateError::BadSlot(_))
        ));
        let deep = "[".repeat(10) + &"]".repeat(10);
        assert_eq!(Template::parse(&deep), Err(TemplateError::TooDeep));
        let nested = Template::parse("[a [b|c]|d]").unwrap();
        let mut rng = Seed(2).stream("t");
        let out = nested.render(&Slots::new(), &mut rng).unwrap();
        assert!(["a b", "a c", "d"].contains(&out.as_str()));
    }

    #[test]
    fn folding() {
        assert_eq!(ascii_fold("Éloïse Müller-Strauß"), "EloiseMuller-Strauss");
        assert_eq!(alnum_lower("Jean-Luc O'Brien"), "jeanlucobrien");
        assert_eq!(slug("Atelier Général d'Études"), "atelier-general-d-etudes");
        assert_eq!(normalise_for_match("Hello, WORLD!"), " hello world ");
        assert_eq!(normalise_for_match("Crème—brûlée"), " creme brulee ");
        assert_eq!(capitalise("été"), "Été");
    }
}
