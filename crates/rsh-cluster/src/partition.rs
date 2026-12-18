//! The clustering function: a pure, deterministic map from a weighted link graph plus
//! analyst constraints to a partition.
//!
//! 1. **Must-links** (analyst pins, confirmed links, merges) are unioned unconditionally.
//! 2. **Transitive links** (strength at or above the transitive threshold, near-certain
//!    evidence such as honeytoken reuse) are unioned strongest first, unless a cannot-link
//!    separates the two groups or the result would exceed the review limit.
//! 3. The resulting groups are merged by **average linkage**: repeatedly merge the pair of
//!    groups whose average link strength over *all* cross pairs (missing links count as 0)
//!    is highest, while it stays at or above the cohesion threshold. A chain A–B–C of weak
//!    links stops after one merge, because {A,B} and C share one link out of two pairs; a
//!    clique of the same links keeps merging.
//!
//! Sources are indexed in identifier order and ties are broken by the smallest member
//! index, so the result depends only on the graph, never on the order evidence arrived in.
//! Strengths are fixed-point integers, so sums are exact.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

/// A cannot-link tag: (constraint number, side).
pub(crate) type Tag = (u32, bool);

/// An eligible automatic link between sources `i < j`, with fixed-point strength `w`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Edge {
    pub i: usize,
    pub j: usize,
    pub w: u32,
}

/// Input of [`partition`].
#[derive(Debug, Default)]
pub(crate) struct PartitionInput {
    pub n: usize,
    pub edges: Vec<Edge>,
    pub must: Vec<(usize, usize)>,
    pub tags: Vec<Vec<Tag>>,
    pub limits: Vec<u32>,
    pub default_limit: u32,
    pub transitive: u32,
    pub cohesion: u32,
}

/// One block of the output partition.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct BlockOut {
    pub members: Vec<usize>,
    /// An automatic merge was refused because of the review limit.
    pub review: bool,
}

struct Groups {
    parent: Vec<usize>,
    members: Vec<Vec<usize>>,
    tags: Vec<BTreeSet<Tag>>,
    limit: Vec<u32>,
    review: Vec<bool>,
}

fn conflict(a: &BTreeSet<Tag>, b: &BTreeSet<Tag>) -> bool {
    let (small, big) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    small.iter().any(|&(k, side)| big.contains(&(k, !side)))
}

impl Groups {
    fn new(input: &PartitionInput) -> Self {
        let n = input.n;
        Self {
            parent: (0..n).collect(),
            members: (0..n).map(|i| vec![i]).collect(),
            tags: (0..n)
                .map(|i| {
                    input
                        .tags
                        .get(i)
                        .map(|t| t.iter().copied().collect())
                        .unwrap_or_default()
                })
                .collect(),
            limit: (0..n)
                .map(|i| {
                    input
                        .limits
                        .get(i)
                        .copied()
                        .unwrap_or(0)
                        .max(input.default_limit)
                })
                .collect(),
            review: vec![false; n],
        }
    }

    fn find(&mut self, mut x: usize) -> usize {
        while let Some(&p) = self.parent.get(x) {
            if p == x {
                break;
            }
            let gp = self.parent.get(p).copied().unwrap_or(p);
            if let Some(slot) = self.parent.get_mut(x) {
                *slot = gp;
            }
            x = p;
        }
        x
    }

    /// Unions the groups of `x` and `y`. `forced` ignores cannot-links and limits.
    fn union(&mut self, x: usize, y: usize, forced: bool) -> bool {
        let (rx, ry) = (self.find(x), self.find(y));
        if rx == ry {
            return true;
        }
        if !forced {
            if conflict(&self.tags[rx], &self.tags[ry]) {
                return false;
            }
            let size = self.members[rx].len() + self.members[ry].len();
            let limit = self.limit[rx].max(self.limit[ry]);
            if size > usize::try_from(limit).unwrap_or(usize::MAX) {
                self.review[rx] = true;
                self.review[ry] = true;
                return false;
            }
        }
        // Keep the root with the smaller smallest member: deterministic and stable.
        let min_x = self.members[rx].first().copied().unwrap_or(rx);
        let min_y = self.members[ry].first().copied().unwrap_or(ry);
        let (keep, gone) = if min_x <= min_y { (rx, ry) } else { (ry, rx) };
        self.parent[gone] = keep;
        let moved = std::mem::take(&mut self.members[gone]);
        let mut merged = std::mem::take(&mut self.members[keep]);
        merged.extend(moved);
        merged.sort_unstable();
        self.members[keep] = merged;
        let t = std::mem::take(&mut self.tags[gone]);
        self.tags[keep].extend(t);
        self.limit[keep] = self.limit[keep].max(self.limit[gone]);
        self.review[keep] = self.review[keep] || self.review[gone];
        true
    }
}

#[derive(PartialEq, Eq)]
struct Candidate {
    sum: u64,
    pairs: u64,
    key: (usize, usize),
    x: usize,
    y: usize,
    vx: u32,
    vy: u32,
}

impl Ord for Candidate {
    fn cmp(&self, o: &Self) -> Ordering {
        let l = u128::from(self.sum) * u128::from(o.pairs);
        let r = u128::from(o.sum) * u128::from(self.pairs);
        l.cmp(&r).then_with(|| o.key.cmp(&self.key))
    }
}

impl PartialOrd for Candidate {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

struct Cluster {
    members: Vec<usize>,
    tags: BTreeSet<Tag>,
    limit: u32,
    review: bool,
    alive: bool,
    version: u32,
    adj: BTreeMap<usize, u64>,
}

/// Computes the partition. Members of each block and the blocks themselves are sorted.
pub(crate) fn partition(input: &PartitionInput) -> Vec<BlockOut> {
    let n = input.n;
    let mut g = Groups::new(input);
    for &(i, j) in &input.must {
        if i < n && j < n {
            g.union(i, j, true);
        }
    }
    let mut strong: Vec<Edge> = input
        .edges
        .iter()
        .copied()
        .filter(|e| e.w >= input.transitive && e.i < n && e.j < n)
        .collect();
    strong.sort_by(|a, b| b.w.cmp(&a.w).then(a.i.cmp(&b.i)).then(a.j.cmp(&b.j)));
    for e in &strong {
        g.union(e.i, e.j, false);
    }

    // Average-linkage agglomeration over the groups.
    let mut roots: Vec<usize> = (0..n).filter(|&i| g.find(i) == i).collect();
    roots.sort_by_key(|&r| g.members[r].first().copied().unwrap_or(r));
    let mut cluster_of = vec![0usize; n];
    let mut clusters: Vec<Cluster> = Vec::with_capacity(roots.len());
    for (ci, &r) in roots.iter().enumerate() {
        for &m in &g.members[r] {
            cluster_of[m] = ci;
        }
        clusters.push(Cluster {
            members: std::mem::take(&mut g.members[r]),
            tags: std::mem::take(&mut g.tags[r]),
            limit: g.limit[r],
            review: g.review[r],
            alive: true,
            version: 0,
            adj: BTreeMap::new(),
        });
    }
    for e in &input.edges {
        if e.i >= n || e.j >= n {
            continue;
        }
        let (ci, cj) = (cluster_of[e.i], cluster_of[e.j]);
        if ci == cj {
            continue;
        }
        *clusters[ci].adj.entry(cj).or_insert(0) += u64::from(e.w);
        *clusters[cj].adj.entry(ci).or_insert(0) += u64::from(e.w);
    }
    let key_of = |c: &Cluster| c.members.first().copied().unwrap_or(usize::MAX);
    let candidate = |clusters: &[Cluster], x: usize, y: usize, sum: u64| {
        let (cx, cy) = (&clusters[x], &clusters[y]);
        let (kx, ky) = (key_of(cx), key_of(cy));
        Candidate {
            sum,
            pairs: (cx.members.len() as u64).saturating_mul(cy.members.len() as u64),
            key: (kx.min(ky), kx.max(ky)),
            x,
            y,
            vx: cx.version,
            vy: cy.version,
        }
    };
    let mut heap = BinaryHeap::new();
    for x in 0..clusters.len() {
        for (&y, &sum) in &clusters[x].adj {
            if x < y {
                heap.push(candidate(&clusters, x, y, sum));
            }
        }
    }
    let cohesion = u128::from(input.cohesion);
    while let Some(c) = heap.pop() {
        let (x, y) = (c.x, c.y);
        if !clusters[x].alive
            || !clusters[y].alive
            || clusters[x].version != c.vx
            || clusters[y].version != c.vy
        {
            continue;
        }
        // Average linkage (fixed point) = sum / pairs. The heap yields the best pair first,
        // so once it is below the threshold nothing else can merge.
        if u128::from(c.sum) < cohesion * u128::from(c.pairs) {
            break;
        }
        if conflict(&clusters[x].tags, &clusters[y].tags) {
            continue;
        }
        let size = clusters[x].members.len() + clusters[y].members.len();
        let limit = clusters[x].limit.max(clusters[y].limit);
        if size > usize::try_from(limit).unwrap_or(usize::MAX) {
            clusters[x].review = true;
            clusters[y].review = true;
            continue;
        }
        let (keep, gone) = if key_of(&clusters[x]) <= key_of(&clusters[y]) {
            (x, y)
        } else {
            (y, x)
        };
        let gone_members = std::mem::take(&mut clusters[gone].members);
        let gone_tags = std::mem::take(&mut clusters[gone].tags);
        let gone_adj = std::mem::take(&mut clusters[gone].adj);
        let gone_limit = clusters[gone].limit;
        let gone_review = clusters[gone].review;
        clusters[gone].alive = false;
        {
            let k = &mut clusters[keep];
            k.members.extend(gone_members);
            k.members.sort_unstable();
            k.tags.extend(gone_tags);
            k.limit = k.limit.max(gone_limit);
            k.review = k.review || gone_review;
            k.version = k.version.wrapping_add(1);
            k.adj.remove(&gone);
        }
        for (w, sum) in gone_adj {
            if w == keep {
                continue;
            }
            *clusters[keep].adj.entry(w).or_insert(0) += sum;
            clusters[w].adj.remove(&gone);
            *clusters[w].adj.entry(keep).or_insert(0) += sum;
        }
        let neighbours: Vec<(usize, u64)> =
            clusters[keep].adj.iter().map(|(&w, &s)| (w, s)).collect();
        for (w, sum) in neighbours {
            if clusters[w].alive {
                heap.push(candidate(&clusters, keep, w, sum));
            }
        }
    }
    let mut out: Vec<BlockOut> = clusters
        .into_iter()
        .filter(|c| c.alive && !c.members.is_empty())
        .map(|c| BlockOut {
            members: c.members,
            review: c.review,
        })
        .collect();
    out.sort_by_key(|b| b.members.first().copied().unwrap_or(usize::MAX));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const W: u32 = 600_000;

    fn input(n: usize, edges: &[(usize, usize, u32)]) -> PartitionInput {
        PartitionInput {
            n,
            edges: edges.iter().map(|&(i, j, w)| Edge { i, j, w }).collect(),
            must: vec![],
            tags: vec![vec![]; n],
            limits: vec![0; n],
            default_limit: 1000,
            transitive: 900_000,
            cohesion: 450_000,
        }
    }

    fn blocks(b: &[BlockOut]) -> Vec<Vec<usize>> {
        b.iter().map(|b| b.members.clone()).collect()
    }

    #[test]
    fn chain_does_not_collapse_clique_does() {
        let chain: Vec<(usize, usize, u32)> = (0..9).map(|i| (i, i + 1, W)).collect();
        let out = partition(&input(10, &chain));
        assert!(
            out.iter().all(|b| b.members.len() <= 2),
            "{:?}",
            blocks(&out)
        );
        let mut clique = vec![];
        for i in 0..6 {
            for j in i + 1..6 {
                clique.push((i, j, W));
            }
        }
        let out = partition(&input(6, &clique));
        assert_eq!(blocks(&out), vec![vec![0, 1, 2, 3, 4, 5]]);
    }

    #[test]
    fn transitive_links_chain() {
        let out = partition(&input(
            4,
            &[(0, 1, 990_000), (1, 2, 990_000), (2, 3, 990_000)],
        ));
        assert_eq!(blocks(&out), vec![vec![0, 1, 2, 3]]);
    }

    #[test]
    fn cannot_link_and_must_link() {
        let mut inp = input(3, &[(0, 1, 990_000), (1, 2, 990_000)]);
        inp.tags[0] = vec![(0, true)];
        inp.tags[2] = vec![(0, false)];
        let out = partition(&inp);
        assert_eq!(blocks(&out), vec![vec![0, 1], vec![2]]);
        let mut inp = input(3, &[]);
        inp.must = vec![(0, 2)];
        assert_eq!(blocks(&partition(&inp)), vec![vec![0, 2], vec![1]]);
    }

    #[test]
    fn review_limit_stops_growth() {
        let mut inp = input(4, &[(0, 1, 990_000), (1, 2, 990_000), (2, 3, 990_000)]);
        inp.default_limit = 2;
        let out = partition(&inp);
        assert!(out.iter().all(|b| b.members.len() <= 2));
        assert!(out.iter().any(|b| b.review));
    }

    #[test]
    fn edge_order_does_not_matter() {
        let edges = vec![(0, 1, W), (1, 2, W), (0, 2, W), (2, 3, W), (3, 4, 990_000)];
        let mut rev = edges.clone();
        rev.reverse();
        assert_eq!(
            blocks(&partition(&input(5, &edges))),
            blocks(&partition(&input(5, &rev)))
        );
    }
}
