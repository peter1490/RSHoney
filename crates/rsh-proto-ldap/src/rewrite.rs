//! Filters as Active Directory reads them: assertion values written in a text form or as an
//! alias (the schema's `text_form` and `value_aliases`), and ambiguous name resolution
//! (MS-ADTS 3.1.1.3.1.3.3), where one assertion stands for one on each of several names.

use crate::eval::AmbiguousName;
use crate::filter::{Ava, Filter, SubstringPart, Substrings};
use crate::octets::Octets;
use crate::schema::Schema;

/// Ambiguous assertions expanded per filter; the rest are left alone (and match nothing).
const MAX_EXPANSIONS: u32 = 16;

/// The DN an assertion value written in another form stands for, by attribute name.
pub(crate) type Resolve<'a> = dyn Fn(&str, &[u8]) -> Option<Vec<u8>> + 'a;

/// `filter` as it is evaluated; `None` when it is read as written.
pub(crate) fn rewrite(
    filter: &Filter,
    schema: &Schema,
    ambiguous: Option<&AmbiguousName>,
    resolve: &Resolve<'_>,
) -> Option<Filter> {
    let mut budget = MAX_EXPANSIONS;
    // Looking an entry up costs a walk of the directory: a few assertions get one.
    let lookups = std::cell::Cell::new(MAX_EXPANSIONS);
    let resolve = |name: &str, value: &[u8]| {
        lookups.set(lookups.get().checked_sub(1)?);
        resolve(name, value)
    };
    walk(filter, schema, ambiguous, &resolve, &mut budget, 0)
}

fn walk(
    filter: &Filter,
    schema: &Schema,
    ambiguous: Option<&AmbiguousName>,
    resolve: &Resolve<'_>,
    budget: &mut u32,
    depth: u32,
) -> Option<Filter> {
    // Filters are decoded with a depth limit; this is a second bound.
    if depth > 1024 {
        return None;
    }
    let is_ambiguous = |attribute: &Octets| {
        ambiguous.is_some_and(|a| {
            std::str::from_utf8(&attribute.0).is_ok_and(|s| s.eq_ignore_ascii_case(&a.attribute))
        })
    };
    let aliased = |a: &Ava| {
        let name = std::str::from_utf8(&a.attribute.0).ok()?;
        let value = schema.assertion_value(name, &a.value.0).or_else(|| {
            let angled = a.value.0.first() == Some(&b'<') && a.value.0.last() == Some(&b'>');
            angled.then(|| resolve(name, &a.value.0)).flatten()
        })?;
        Some(Ava {
            attribute: a.attribute.clone(),
            value: Octets(value),
        })
    };
    match filter {
        Filter::And(items) | Filter::Or(items) => {
            let new: Vec<Option<Filter>> = items
                .iter()
                .map(|f| walk(f, schema, ambiguous, resolve, budget, depth + 1))
                .collect();
            if new.iter().all(Option::is_none) {
                return None;
            }
            let items = new
                .into_iter()
                .zip(items)
                .map(|(n, old)| n.unwrap_or_else(|| old.clone()))
                .collect();
            Some(match filter {
                Filter::And(_) => Filter::And(items),
                _ => Filter::Or(items),
            })
        }
        Filter::Not(f) => {
            walk(f, schema, ambiguous, resolve, budget, depth + 1).map(|f| Filter::Not(Box::new(f)))
        }
        Filter::Equality(a) if is_ambiguous(&a.attribute) => {
            let names = ambiguous?;
            *budget = budget.checked_sub(1)?;
            Some(match a.value.0.strip_prefix(b"=") {
                Some(exact) => expand(names, exact, true),
                None => expand(names, &a.value.0, false),
            })
        }
        // `(anr=john*)`: a prefix search, as `(anr=john)` is.
        Filter::Substrings(s) if is_ambiguous(&s.attribute) => {
            let names = ambiguous?;
            *budget = budget.checked_sub(1)?;
            match s.parts.as_slice() {
                [SubstringPart::Initial(v)] => Some(expand(names, &v.0, false)),
                _ => Some(Filter::Or(Vec::new())),
            }
        }
        Filter::Present(a) if is_ambiguous(a) => Some(Filter::Or(Vec::new())),
        Filter::Equality(a) => aliased(a).map(Filter::Equality),
        _ => None,
    }
}

/// The assertions one ambiguous value stands for.
fn expand(names: &AmbiguousName, value: &[u8], exact: bool) -> Filter {
    if value.is_empty() {
        return Filter::Or(Vec::new());
    }
    let assert = |attribute: &str, value: &[u8]| {
        let attribute = Octets::from(attribute);
        let value = Octets(value.to_vec());
        if exact {
            Filter::Equality(Ava { attribute, value })
        } else {
            Filter::Substrings(Substrings {
                attribute,
                parts: vec![SubstringPart::Initial(value)],
            })
        }
    };
    let mut any: Vec<Filter> = names.attributes.iter().map(|a| assert(a, value)).collect();
    // "john smith" also means a given name and a surname, either way round.
    if let Some(space) = value.iter().position(|&b| b == b' ') {
        let (x, rest) = value.split_at(space);
        let y = rest.get(1..).unwrap_or_default();
        if !x.is_empty() && !y.is_empty() {
            for (first, last) in [(x, y), (y, x)] {
                any.push(Filter::And(vec![
                    assert(&names.first, first),
                    assert(&names.last, last),
                ]));
            }
        }
    }
    Filter::Or(any)
}
