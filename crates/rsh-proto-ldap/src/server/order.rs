//! Entry order of one-level, subtree and children searches (persona `search.entry_order`).
//!
//! [`EntryOrder::TreeWalk`] describes a server that, depending on how many entries the scope
//! holds and how many candidates the filter's indexes leave, either walks the directory tree
//! or returns entries by position in the store. The walk returns the base (subtree scope),
//! then every child of a node before descending into each child in turn, the children of a
//! node sorted by the persona's sibling order.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::pin::Pin;

use super::lossy;
use super::search::Cand;
use crate::dn;
use crate::eval::YIELD_STEPS;
use crate::filter::Filter;
use crate::overlay::{OverlayEntry, PrincipalView};
use crate::persona::{EntryOrder, SiblingOrder, WalkWhen};
use crate::schema::Syntax;
use crate::store::{DirectoryStore, Entry, EntryId, IndexQuery};

/// Where an entry comes in the order entries were created: loaded ones, then added ones.
pub(super) type Position = (u8, u64);

/// The work an estimate may do, counted like the steps of a filter evaluation; the task
/// yields as it goes.
pub(super) struct Work {
    budget: u64,
    spent: u64,
    next_yield: u64,
}

impl Work {
    pub(super) fn new(budget: u64) -> Self {
        Self {
            budget,
            spent: 0,
            next_yield: YIELD_STEPS,
        }
    }

    /// The steps done so far.
    pub(super) fn spent(&self) -> u64 {
        self.spent
    }

    /// Counts `n` steps; `false` once the budget is spent.
    async fn spend(&mut self, n: usize) -> bool {
        self.spent = self
            .spent
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if self.spent >= self.next_yield {
            self.next_yield = self.spent.saturating_add(YIELD_STEPS);
            tokio::task::yield_now().await;
        }
        self.spent <= self.budget
    }
}

/// How many candidates the indexes leave for a filter in each naming context asked
/// about; `None` where working it out ran out of budget.
#[derive(Default)]
pub(super) struct Estimates(Vec<(String, Option<usize>)>);

/// One indexed assertion of a filter.
#[derive(Clone, PartialEq, Eq, Hash)]
enum Atom {
    Equal(String, Vec<u8>),
    AtLeast(String, i128),
    AtMost(String, i128),
    /// A value that no entry can have.
    Nothing,
}

/// The part of a filter that the indexes answer, each distinct assertion once.
enum Node {
    All,
    Atom(usize),
    And(Vec<Node>),
    Or(Vec<Node>),
}

/// What a pass over entries looks for under one attribute.
#[derive(Default)]
struct Wanted {
    equal: HashMap<Vec<u8>, usize>,
    at_least: Vec<(i128, usize)>,
    at_most: Vec<(i128, usize)>,
}

impl Wanted {
    fn add(&mut self, atom: &Atom, i: usize) {
        match atom {
            Atom::Equal(_, v) => {
                self.equal.insert(v.clone(), i);
            }
            Atom::AtLeast(_, n) => self.at_least.push((*n, i)),
            Atom::AtMost(_, n) => self.at_most.push((*n, i)),
            Atom::Nothing => {}
        }
    }
}

/// The position of a candidate.
pub(super) fn position(c: &Cand, view: Option<&PrincipalView>) -> Position {
    match c {
        Cand::Store(i) => (0, u64::from(*i)),
        Cand::Added(n) => (
            1,
            view.and_then(|v| v.entries.get_index_of(n))
                .unwrap_or(usize::MAX) as u64,
        ),
    }
}

/// The entries the principal added under `ndn`, `ndn` included.
fn added_under<'a>(
    store: &'a dyn DirectoryStore,
    view: Option<&'a PrincipalView>,
    ndn: &'a str,
) -> impl Iterator<Item = (usize, &'a str, &'a Entry)> + 'a {
    view.into_iter()
        .flat_map(|v| v.entries.iter().enumerate())
        .filter_map(move |(i, (k, e))| match e {
            OverlayEntry::Present(e) if dn::is_under(k, ndn) && store.lookup(k).is_none() => {
                Some((i, k.as_str(), e))
            }
            _ => None,
        })
}

/// Whether an index answers `filter` ([`EntryOrder::Index`]): an equality assertion on an
/// indexed attribute, an AND with such a part, or an OR of such parts.
fn from_index(filter: &Filter, schema: &crate::schema::Schema, depth: u32) -> bool {
    if depth > 1024 {
        return false;
    }
    match filter {
        Filter::Equality(a) => schema.is_indexed(&lossy(&a.attribute)),
        Filter::And(items) => items.iter().any(|f| from_index(f, schema, depth + 1)),
        Filter::Or(items) => {
            !items.is_empty() && items.iter().all(|f| from_index(f, schema, depth + 1))
        }
        _ => false,
    }
}

/// [`EntryOrder::Index`]: where the search is answered from an index, puts `cands` in the
/// byte order of their `key` value (those without one last).
pub(super) fn by_index(
    cands: &mut [Cand],
    store: &dyn DirectoryStore,
    view: Option<&PrincipalView>,
    filter: &Filter,
    scope: i64,
    policy: &EntryOrder,
) {
    let EntryOrder::Index { key, one_level } = policy else {
        return;
    };
    let schema = store.schema();
    if !((scope == 1 && *one_level) || from_index(filter, schema, 0)) {
        return;
    }
    let key = schema.canonical(key);
    cands.sort_by_cached_key(|c| {
        let value = match c {
            Cand::Store(i) => store.entry(*i),
            Cand::Added(n) => view.and_then(|v| match v.get(n) {
                Some(OverlayEntry::Present(e)) => Some(e),
                _ => None,
            }),
        }
        .and_then(|e| e.get(&key))
        .and_then(|a| a.values.first())
        .map(|v| v.bytes.to_vec());
        (value.is_none(), value)
    });
}

/// Puts `cands` (entries within the scope of `base_ndn`, the principal's added ones
/// included) in the persona's order. `true` when that is the order the entries were
/// created in, where an entry reached twice is returned once.
#[allow(clippy::too_many_arguments)]
pub(super) fn order(
    cands: &mut [Cand],
    store: &dyn DirectoryStore,
    view: Option<&PrincipalView>,
    base_ndn: &str,
    scope: i64,
    paged: bool,
    policy: &EntryOrder,
    estimates: &Estimates,
) -> bool {
    let EntryOrder::TreeWalk {
        siblings,
        when,
        paged_in_store_order,
        ..
    } = policy
    else {
        return false;
    };
    if paged && *paged_in_store_order {
        cands.sort_by_cached_key(|c| position(c, view));
        return true;
    }
    if *when == WalkWhen::FewerInScope
        && let Some(context) = store
            .naming_contexts()
            .iter()
            .find(|nc| dn::is_under(base_ndn, nc))
    {
        let in_scope = store.lookup(base_ndn).map_or(0, |base| {
            if scope == 1 {
                store.children(base).len()
            } else {
                subtree_len(store, base)
            }
        });
        let added_in_scope = added_under(store, view, base_ndn)
            .filter(|(_, k, _)| scope != 1 || dn::split_first(k).1 == base_ndn)
            .count();
        // Not worked out: the store's order.
        let candidates = estimates
            .0
            .iter()
            .find(|(c, _)| c == context)
            .and_then(|(_, n)| *n);
        if candidates.is_none_or(|n| in_scope.saturating_add(added_in_scope) >= n) {
            cands.sort_by_cached_key(|c| position(c, view));
            return true;
        }
    }
    let sibling = |ndn: &str| -> (u64, Vec<u8>) {
        let rdn = dn::split_first(ndn).0.as_bytes();
        let first = match siblings {
            SiblingOrder::NameLengthThenBytes => rdn.len() as u64,
            SiblingOrder::Store => store.lookup(ndn).map_or(u64::MAX, u64::from),
            SiblingOrder::NameBytes => 0,
        };
        (first, rdn.to_vec())
    };
    // The walk returns an entry with its siblings when it reaches their parent, parents
    // being reached depth first: the base, then by the parent's path, then by name.
    cands.sort_by_cached_key(|c| {
        let ndn = match c {
            Cand::Store(i) => store.entry(*i).map(|e| e.ndn.to_string()),
            Cand::Added(n) => Some(n.clone()),
        }
        .unwrap_or_default();
        let mut path = Vec::new();
        let mut cur = ndn.as_str();
        // DNs are bounded in size; the guard is a second bound on the depth.
        while cur != base_ndn && !cur.is_empty() && path.len() < 512 {
            path.push(sibling(cur));
            cur = dn::split_first(cur).1;
        }
        path.reverse();
        let own = path.pop();
        (own.is_some(), path, own)
    });
    false
}

/// Entries in the subtree of `id`, `id` included.
fn subtree_len(store: &dyn DirectoryStore, id: EntryId) -> usize {
    let mut v = Vec::new();
    store.subtree(id, &mut v);
    v.len()
}

/// Works out, for each of `contexts`, how many candidates the equality indexes leave for
/// `filter`, where the persona's order depends on it.
pub(super) async fn estimate(
    filter: &Filter,
    store: &dyn DirectoryStore,
    view: Option<&PrincipalView>,
    contexts: &[&str],
    paged: bool,
    policy: &EntryOrder,
    work: &mut Work,
) -> Estimates {
    let mut out = Estimates::default();
    let EntryOrder::TreeWalk {
        when: WalkWhen::FewerInScope,
        equality_indexes,
        paged_in_store_order,
        ..
    } = policy
    else {
        return out;
    };
    if paged && *paged_in_store_order {
        return out;
    }
    let schema = store.schema();
    let indexed: BTreeSet<String> = equality_indexes
        .iter()
        .map(|i| schema.canonical(i))
        .collect();
    let mut atoms = HashMap::new();
    let tree = plan(filter, store, &indexed, &mut atoms);
    let mut listed: Vec<(&Atom, usize)> = atoms.iter().map(|(a, i)| (a, *i)).collect();
    listed.sort_unstable_by_key(|(_, i)| *i);
    for context in contexts {
        let n = count(&tree, &listed, store, view, context, work).await;
        out.0.push(((*context).to_owned(), n));
    }
    out
}

/// The indexed part of `f`, its distinct assertions numbered into `atoms`.
fn plan(
    f: &Filter,
    store: &dyn DirectoryStore,
    indexed: &BTreeSet<String>,
    atoms: &mut HashMap<Atom, usize>,
) -> Node {
    let schema = store.schema();
    let mut number = |atom: Atom| {
        let next = atoms.len();
        Node::Atom(*atoms.entry(atom).or_insert(next))
    };
    match f {
        Filter::Equality(a) => {
            let key = schema.canonical(&lossy(&a.attribute));
            if !indexed.contains(&key) {
                return Node::All;
            }
            match schema.normalize(&key, &a.value) {
                Some(norm) => number(Atom::Equal(key, norm)),
                None => number(Atom::Nothing),
            }
        }
        Filter::GreaterOrEqual(a) | Filter::LessOrEqual(a) => {
            // An integer equality index keeps its keys in order, so it also answers ranges.
            let key = schema.canonical(&lossy(&a.attribute));
            if !indexed.contains(&key) || schema.syntax(&key) != Syntax::Integer {
                return Node::All;
            }
            match integer(&a.value) {
                Some(n) if matches!(f, Filter::GreaterOrEqual(_)) => number(Atom::AtLeast(key, n)),
                Some(n) => number(Atom::AtMost(key, n)),
                None => number(Atom::Nothing),
            }
        }
        Filter::And(items) | Filter::Or(items) => {
            let and = matches!(f, Filter::And(_));
            let mut seen = BTreeSet::new();
            let mut children = Vec::new();
            for item in items {
                match plan(item, store, indexed, atoms) {
                    // An AND is as narrow as its other items; an OR as wide as this one.
                    Node::All if and => {}
                    Node::All => return Node::All,
                    Node::Atom(i) if !seen.insert(i) => {}
                    node => children.push(node),
                }
            }
            match (and, children.is_empty()) {
                (true, true) => Node::All,
                (true, false) => Node::And(children),
                (false, _) => Node::Or(children),
            }
        }
        _ => Node::All,
    }
}

/// The number of candidates `tree` leaves in `context`, or `None` out of budget.
async fn count(
    tree: &Node,
    atoms: &[(&Atom, usize)],
    store: &dyn DirectoryStore,
    view: Option<&PrincipalView>,
    context: &str,
    work: &mut Work,
) -> Option<usize> {
    let root = store.lookup(context);
    let mut sets: Vec<BTreeSet<Position>> = vec![BTreeSet::new(); atoms.len()];
    // Loaded entries: from the store's index where it has one, else by one pass.
    let mut scanned: BTreeMap<&str, Wanted> = BTreeMap::new();
    let mut everywhere: BTreeMap<&str, Wanted> = BTreeMap::new();
    for (atom, i) in atoms {
        let key = match atom {
            Atom::Equal(k, _) | Atom::AtLeast(k, _) | Atom::AtMost(k, _) => k.as_str(),
            Atom::Nothing => continue,
        };
        everywhere.entry(key).or_default().add(atom, *i);
        let found = match atom {
            Atom::Equal(_, norm) => store.index_lookup(key, IndexQuery::Equal(norm)),
            _ => None,
        };
        let Some(found) = found else {
            scanned.entry(key).or_default().add(atom, *i);
            continue;
        };
        if !work.spend(found.len().saturating_add(1)).await {
            return None;
        }
        if let Some(set) = sets.get_mut(*i) {
            set.extend(
                found
                    .into_iter()
                    .filter(|i| {
                        store
                            .entry(*i)
                            .is_some_and(|e| dn::is_under(&e.ndn, context))
                    })
                    .map(|i| (0, u64::from(i))),
            );
        }
    }
    if !scanned.is_empty()
        && let Some(root) = root
    {
        let mut all = Vec::new();
        store.subtree(root, &mut all);
        for i in all {
            let Some(e) = store.entry(i) else {
                continue;
            };
            let did = matches(e, (0, u64::from(i)), &scanned, store, &mut sets);
            if !work.spend(did).await {
                return None;
            }
        }
    }
    for (i, _, e) in added_under(store, view, context) {
        let did = matches(e, (1, i as u64), &everywhere, store, &mut sets);
        if !work.spend(did).await {
            return None;
        }
    }
    let total = match combine(tree, &sets, work).await? {
        Some(set) => set.len(),
        // The candidates are then every identifier up to the last one added, which
        // counts one that was deleted afterwards (ord-after-delete).
        None => root
            .map_or(0, |root| subtree_len(store, root))
            .saturating_add(added_under(store, view, context).count())
            .saturating_add(usize::from(view.is_some_and(|v| v.deleted_since_add))),
    };
    Some(total)
}

/// Adds `entry` to the sets of the assertions it meets; returns the steps taken.
fn matches(
    entry: &Entry,
    at: Position,
    wanted: &BTreeMap<&str, Wanted>,
    store: &dyn DirectoryStore,
    sets: &mut [BTreeSet<Position>],
) -> usize {
    let schema = store.schema();
    let mut steps = 1usize;
    for (key, w) in wanted {
        let Some(attribute) = entry.get(key) else {
            continue;
        };
        for v in &attribute.values {
            steps = steps.saturating_add(1);
            let mut hit = |i: usize| {
                if let Some(set) = sets.get_mut(i) {
                    set.insert(at);
                }
            };
            if !w.equal.is_empty()
                && let Some(norm) = schema.normalize(key, &v.bytes)
                && let Some(i) = w.equal.get(norm.as_slice())
            {
                hit(*i);
            }
            if let Some(n) = integer(&v.bytes) {
                for (bound, i) in &w.at_least {
                    steps = steps.saturating_add(1);
                    if n >= *bound {
                        hit(*i);
                    }
                }
                for (bound, i) in &w.at_most {
                    steps = steps.saturating_add(1);
                    if n <= *bound {
                        hit(*i);
                    }
                }
            }
        }
    }
    steps
}

/// The set a node leaves (`None` inside: every entry), or `None` out of budget.
type Combined<'a> = Pin<Box<dyn Future<Output = Option<Option<BTreeSet<Position>>>> + Send + 'a>>;

/// The set `node` leaves (`None` inside: every entry); `None` out of budget. The depth
/// is the filter's, which the decoder bounds.
fn combine<'a>(node: &'a Node, sets: &'a [BTreeSet<Position>], work: &'a mut Work) -> Combined<'a> {
    Box::pin(async move {
        let (items, and) = match node {
            Node::All => return Some(None),
            Node::Atom(i) => {
                let set = sets.get(*i).cloned().unwrap_or_default();
                return work.spend(set.len()).await.then_some(Some(set));
            }
            Node::And(items) => (items, true),
            Node::Or(items) => (items, false),
        };
        let mut all: Option<BTreeSet<Position>> = None;
        for item in items {
            let borrowed;
            let owned;
            // An assertion's own set is read in place.
            let set = match item {
                Node::Atom(i) => {
                    borrowed = sets.get(*i)?;
                    borrowed
                }
                other => {
                    owned = combine(other, sets, work).await??;
                    &owned
                }
            };
            let steps = match (&all, and) {
                (Some(a), true) => a.len().saturating_add(1),
                _ => set.len().saturating_add(1),
            };
            if !work.spend(steps).await {
                return None;
            }
            match &mut all {
                None => all = Some(set.clone()),
                Some(a) if and => a.retain(|p| set.contains(p)),
                Some(a) => a.extend(set.iter().copied()),
            }
        }
        Some(Some(all.unwrap_or_default()))
    })
}

/// A decimal integer value (surrounding spaces ignored).
fn integer(v: &[u8]) -> Option<i128> {
    std::str::from_utf8(v).ok()?.trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Poll, Waker};

    use super::*;
    use crate::store::MemDirectory;

    const SUFFIX: &str = "dc=example";

    /// `n` entries of one naming context, `uid` not indexed by the store.
    fn directory(n: usize) -> MemDirectory {
        let mut yaml = String::from(
            "schema:\n  default_syntax: case_ignore\n  attributes:\n    \
             - { name: objectClass }\n    - { name: dc }\n    - { name: uid }\n    \
             - { name: uidNumber, syntax: integer }\nnaming_contexts: [\"dc=example\"]\n\
             entries:\n  - { dn: \"dc=example\", attributes: { objectClass: domain } }\n",
        );
        for i in 0..n {
            yaml.push_str(&format!(
                "  - {{ dn: \"uid=u{i},dc=example\", attributes: {{ uid: u{i}, uidNumber: \"{i}\" }} }}\n"
            ));
        }
        MemDirectory::from_yaml(&yaml).expect("directory")
    }

    fn policy() -> EntryOrder {
        EntryOrder::TreeWalk {
            siblings: SiblingOrder::Store,
            when: WalkWhen::FewerInScope,
            equality_indexes: vec!["uid".into(), "uidNumber".into()],
            paged_in_store_order: false,
        }
    }

    /// The estimate, and how many times its future was polled.
    fn run(filter: &Filter, store: &MemDirectory, work: &mut Work) -> (Estimates, usize) {
        let policy = policy();
        let mut future = Box::pin(estimate(
            filter,
            store,
            None,
            &[SUFFIX],
            false,
            &policy,
            work,
        ));
        let mut context = Context::from_waker(Waker::noop());
        let mut polls = 1;
        loop {
            match future.as_mut().poll(&mut context) {
                Poll::Ready(e) => return (e, polls),
                Poll::Pending => polls += 1,
            }
        }
    }

    fn or(n: usize, term: impl Fn(usize) -> String) -> Filter {
        let items: String = (0..n).map(term).collect();
        Filter::parse_str(&format!("(|{items})")).expect("filter")
    }

    #[test]
    fn the_work_does_not_grow_with_terms_times_entries() {
        let store = directory(1000);
        let mut work = Work::new(u64::MAX);
        let (estimates, _) = run(&or(4000, |i| format!("(uid=x{i})")), &store, &mut work);
        assert_eq!(estimates.0, [(SUFFIX.to_owned(), Some(0))]);
        // One pass over the entries, whatever the number of terms.
        assert!(work.spent() < 20_000, "{} steps", work.spent());

        // A term written 4000 times is computed once.
        let mut work = Work::new(u64::MAX);
        let (estimates, _) = run(&or(4000, |_| "(uid=u1)".into()), &store, &mut work);
        assert_eq!(estimates.0, [(SUFFIX.to_owned(), Some(1))]);
        assert!(work.spent() < 10_000, "{} steps", work.spent());
    }

    #[test]
    fn a_long_estimate_yields() {
        let store = directory(3000);
        let mut work = Work::new(u64::MAX);
        let filter = or(200, |i| format!("(uidNumber>={i})"));
        let (_, polls) = run(&filter, &store, &mut work);
        assert!(work.spent() > YIELD_STEPS);
        assert!(polls > 1, "{polls} polls for {} steps", work.spent());
    }

    #[test]
    fn out_of_budget_the_store_order_is_kept() {
        let store = directory(100);
        let mut work = Work::new(50);
        let filter = or(3, |i| format!("(uid=u{i})"));
        let (estimates, _) = run(&filter, &store, &mut work);
        assert_eq!(estimates.0, [(SUFFIX.to_owned(), None)]);
        // It stops at the step that crosses the budget.
        assert!(work.spent() <= 60, "{} steps", work.spent());

        let mut cands: Vec<Cand> = (0..=100).rev().map(Cand::Store).collect();
        let created = order(
            &mut cands,
            &store,
            None,
            SUFFIX,
            2,
            false,
            &policy(),
            &estimates,
        );
        assert!(created);
        assert!(matches!(cands.first(), Some(Cand::Store(0))));
    }
}
