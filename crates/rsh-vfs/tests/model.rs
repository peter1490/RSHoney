//! Model-based testing: random operation sequences on the overlay filesystem are compared,
//! result by result, with a plain in-memory tree that has no layers at all. Restarts (restore
//! from the store) are interleaved, and a second actor must keep seeing the base.

mod common;

use std::collections::BTreeMap;

use common::*;
use proptest::prelude::*;
use rsh_vfs::*;

const MANIFEST: &str = r#"
# UNVERIFIED — not captured from a reference system
rules:
  flavor: unix
  case_sensitive: true
  dotdot: physical
  max_component_len: 255
  max_path_len: 4096
  max_depth: 1000
  max_symlink_hops: 40
  dir_link_count: subdirs_plus_two
  block_size: 4096
defaults:
  file_mode: "0644"
  dir_mode: "0755"
  symlink_mode: "0777"
  uid: 0
  gid: 0
  mtime: "2024-01-01T00:00:00Z"
  dir_size: 4096
  first_inode: 2
entries:
  - { path: /a/x, type: file, content: { inline: "ax" } }
  - { path: /a/b/y, type: file, content: { inline: "aby" } }
  - { path: /c, type: file, content: { inline: "c" } }
  - { path: /b, type: dir }
"#;

#[derive(Clone, Debug, PartialEq)]
enum MNode {
    File(Vec<u8>),
    Dir,
}

type Key = Vec<String>;

#[derive(Clone, Debug)]
struct Model {
    nodes: BTreeMap<Key, MNode>,
}

struct Parsed {
    comps: Vec<String>,
    trailing: bool,
    last_dot: bool,
}

enum Walk {
    Found(Key),
    Missing(Key, String),
}

fn parse(p: &str) -> Parsed {
    let mut comps = Vec::new();
    let mut trailing = false;
    let mut last_dot = false;
    for seg in p.split('/') {
        if seg.is_empty() {
            trailing = true;
            continue;
        }
        trailing = false;
        last_dot = seg == "." || seg == "..";
        comps.push(seg.to_owned());
    }
    if comps.is_empty() {
        trailing = false;
    }
    Parsed {
        comps,
        trailing,
        last_dot,
    }
}

impl Model {
    fn new() -> Self {
        let mut nodes = BTreeMap::new();
        let k = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Key>();
        nodes.insert(k(&[]), MNode::Dir);
        nodes.insert(k(&["a"]), MNode::Dir);
        nodes.insert(k(&["a", "x"]), MNode::File(b"ax".to_vec()));
        nodes.insert(k(&["a", "b"]), MNode::Dir);
        nodes.insert(k(&["a", "b", "y"]), MNode::File(b"aby".to_vec()));
        nodes.insert(k(&["c"]), MNode::File(b"c".to_vec()));
        nodes.insert(k(&["b"]), MNode::Dir);
        Model { nodes }
    }

    fn is_dir(&self, k: &Key) -> bool {
        matches!(self.nodes.get(k), Some(MNode::Dir))
    }

    fn walk(&self, p: &Parsed) -> Result<Walk, VfsError> {
        let mut cur: Key = Vec::new();
        let n = p.comps.len();
        for (i, c) in p.comps.iter().enumerate() {
            if !self.is_dir(&cur) {
                return Err(VfsError::NotADirectory);
            }
            match c.as_str() {
                "." => {}
                ".." => {
                    cur.pop();
                }
                name => {
                    let mut next = cur.clone();
                    next.push(name.to_owned());
                    if !self.nodes.contains_key(&next) {
                        return if i + 1 == n {
                            Ok(Walk::Missing(cur, name.to_owned()))
                        } else {
                            Err(VfsError::ParentNotFound)
                        };
                    }
                    cur = next;
                }
            }
        }
        if p.trailing && !self.is_dir(&cur) {
            return Err(VfsError::NotADirectory);
        }
        Ok(Walk::Found(cur))
    }

    fn children(&self, k: &Key) -> Vec<String> {
        self.nodes
            .keys()
            .filter(|c| c.len() == k.len() + 1 && c.starts_with(k))
            .filter_map(|c| c.last().cloned())
            .collect()
    }

    fn remove_tree(&mut self, k: &Key) {
        self.nodes.retain(|c, _| !c.starts_with(k));
    }

    fn file_mut(&mut self, k: &Key) -> &mut Vec<u8> {
        match self.nodes.get_mut(k) {
            Some(MNode::File(v)) => v,
            _ => panic!("model: not a file"),
        }
    }
}

#[derive(Clone, Debug)]
enum Op {
    Read(String),
    List(String),
    Stat(String),
    WriteFile(String, Vec<u8>),
    Write(String, u64, Vec<u8>),
    Append(String, Vec<u8>),
    Truncate(String, u64),
    Mkdir(String),
    Unlink(String),
    Rmdir(String),
    RemoveAll(String),
    Rename(String, String, bool),
    Restart,
}

fn path() -> impl Strategy<Value = String> {
    let name = prop::sample::select(vec![
        "a", "a", "a", "b", "b", "b", "c", "x", "x", "y", ".", "..",
    ]);
    (
        prop::collection::vec(name, 0..4),
        any::<bool>(),
        prop::bool::weighted(0.15),
    )
        .prop_map(|(v, abs, trail)| {
            let mut s = if abs || v.is_empty() {
                "/".to_owned()
            } else {
                String::new()
            };
            s.push_str(&v.join("/"));
            if trail && !v.is_empty() {
                s.push('/');
            }
            s
        })
}

fn data() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(any::<u8>(), 0..8)
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        2 => path().prop_map(Op::Read),
        2 => path().prop_map(Op::List),
        2 => path().prop_map(Op::Stat),
        3 => (path(), data()).prop_map(|(p, d)| Op::WriteFile(p, d)),
        2 => (path(), 0u64..12, data()).prop_map(|(p, o, d)| Op::Write(p, o, d)),
        1 => (path(), data()).prop_map(|(p, d)| Op::Append(p, d)),
        1 => (path(), 0u64..12).prop_map(|(p, n)| Op::Truncate(p, n)),
        3 => path().prop_map(Op::Mkdir),
        2 => path().prop_map(Op::Unlink),
        2 => path().prop_map(Op::Rmdir),
        1 => path().prop_map(Op::RemoveAll),
        4 => (path(), path(), any::<bool>()).prop_map(|(a, b, r)| Op::Rename(a, b, r)),
        1 => Just(Op::Restart),
    ]
}

/// What an operation returned, in a form both sides can produce.
#[derive(Debug, PartialEq)]
enum Out {
    Unit,
    Bytes(Vec<u8>),
    Names(Vec<String>),
    Stat(FileType, u64),
    Size(u64),
}

fn model_apply(m: &mut Model, op: &Op) -> Result<Out, VfsError> {
    match op {
        Op::Read(p) => match m.walk(&parse(p))? {
            Walk::Missing(..) => Err(VfsError::NotFound),
            Walk::Found(k) => match m.nodes.get(&k) {
                Some(MNode::File(v)) => Ok(Out::Bytes(v.clone())),
                _ => Err(VfsError::IsADirectory),
            },
        },
        Op::List(p) => match m.walk(&parse(p))? {
            Walk::Missing(..) => Err(VfsError::NotFound),
            Walk::Found(k) if m.is_dir(&k) => Ok(Out::Names(m.children(&k))),
            Walk::Found(_) => Err(VfsError::NotADirectory),
        },
        Op::Stat(p) => match m.walk(&parse(p))? {
            Walk::Missing(..) => Err(VfsError::NotFound),
            Walk::Found(k) => Ok(match m.nodes.get(&k) {
                Some(MNode::File(v)) => Out::Stat(FileType::File, v.len() as u64),
                _ => Out::Stat(FileType::Dir, 4096),
            }),
        },
        Op::WriteFile(p, d) | Op::Write(p, _, d) => {
            let parsed = parse(p);
            let off = match op {
                // A write of no bytes points nowhere: as write(2), it extends nothing.
                Op::Write(_, o, _) => Some(if d.is_empty() { 0 } else { *o as usize }),
                _ => None,
            };
            match m.walk(&parsed)? {
                Walk::Missing(parent, name) => {
                    if parsed.trailing {
                        return Err(VfsError::IsADirectory);
                    }
                    let mut v = vec![0u8; off.unwrap_or(0)];
                    v.extend_from_slice(d);
                    let len = v.len() as u64;
                    let mut k = parent;
                    k.push(name);
                    m.nodes.insert(k, MNode::File(v));
                    Ok(Out::Size(len))
                }
                Walk::Found(k) => {
                    if m.is_dir(&k) {
                        return Err(VfsError::IsADirectory);
                    }
                    let f = m.file_mut(&k);
                    match off {
                        None => *f = d.clone(),
                        Some(o) => {
                            let end = o + d.len();
                            if f.len() < end {
                                f.resize(end, 0);
                            }
                            f[o..end].copy_from_slice(d);
                        }
                    }
                    Ok(Out::Size(f.len() as u64))
                }
            }
        }
        Op::Append(p, d) => match m.walk(&parse(p))? {
            Walk::Missing(..) => Err(VfsError::NotFound),
            Walk::Found(k) if m.is_dir(&k) => Err(VfsError::IsADirectory),
            Walk::Found(k) => {
                let f = m.file_mut(&k);
                f.extend_from_slice(d);
                Ok(Out::Size(f.len() as u64))
            }
        },
        Op::Truncate(p, n) => match m.walk(&parse(p))? {
            Walk::Missing(..) => Err(VfsError::NotFound),
            Walk::Found(k) if m.is_dir(&k) => Err(VfsError::IsADirectory),
            Walk::Found(k) => {
                m.file_mut(&k).resize(*n as usize, 0);
                Ok(Out::Size(*n))
            }
        },
        Op::Mkdir(p) => match m.walk(&parse(p))? {
            Walk::Found(_) => Err(VfsError::AlreadyExists),
            Walk::Missing(mut parent, name) => {
                parent.push(name);
                m.nodes.insert(parent, MNode::Dir);
                Ok(Out::Unit)
            }
        },
        Op::Unlink(p) => match m.walk(&parse(p))? {
            Walk::Missing(..) => Err(VfsError::NotFound),
            Walk::Found(k) if m.is_dir(&k) => Err(VfsError::IsADirectory),
            Walk::Found(k) => {
                m.nodes.remove(&k);
                Ok(Out::Unit)
            }
        },
        Op::Rmdir(p) => {
            let parsed = parse(p);
            match m.walk(&parsed)? {
                Walk::Missing(..) => Err(VfsError::NotFound),
                Walk::Found(_) if parsed.last_dot => Err(VfsError::InvalidArgument),
                Walk::Found(k) if !m.is_dir(&k) => Err(VfsError::NotADirectory),
                Walk::Found(k) if k.is_empty() => Err(VfsError::Busy),
                Walk::Found(k) if !m.children(&k).is_empty() => Err(VfsError::DirectoryNotEmpty),
                Walk::Found(k) => {
                    m.nodes.remove(&k);
                    Ok(Out::Unit)
                }
            }
        }
        Op::RemoveAll(p) => {
            let parsed = parse(p);
            match m.walk(&parsed)? {
                Walk::Missing(..) => Err(VfsError::NotFound),
                Walk::Found(_) if parsed.last_dot => Err(VfsError::InvalidArgument),
                Walk::Found(k) if k.is_empty() => Err(VfsError::Busy),
                Walk::Found(k) => {
                    m.remove_tree(&k);
                    Ok(Out::Unit)
                }
            }
        }
        Op::Rename(s, d, replace) => {
            let ps = parse(s);
            let src = match m.walk(&ps)? {
                Walk::Missing(..) => return Err(VfsError::NotFound),
                Walk::Found(k) => k,
            };
            if src.is_empty() {
                return Err(VfsError::Busy);
            }
            if ps.last_dot {
                return Err(VfsError::InvalidArgument);
            }
            let pd = parse(d);
            let (dst, dst_found) = match m.walk(&pd)? {
                Walk::Found(k) => (k, true),
                Walk::Missing(mut parent, name) => {
                    parent.push(name);
                    (parent, false)
                }
            };
            if dst.is_empty() {
                return Err(VfsError::Busy);
            }
            if pd.last_dot {
                return Err(VfsError::InvalidArgument);
            }
            let src_dir = m.is_dir(&src);
            if !dst_found && pd.trailing && !src_dir {
                return Err(VfsError::NotADirectory);
            }
            if src == dst {
                return Ok(Out::Unit);
            }
            if dst.starts_with(&src) {
                return Err(VfsError::InvalidArgument);
            }
            if dst_found {
                if !replace {
                    return Err(VfsError::AlreadyExists);
                }
                let dst_dir = m.is_dir(&dst);
                match (src_dir, dst_dir) {
                    (true, false) => return Err(VfsError::NotADirectory),
                    (false, true) => return Err(VfsError::IsADirectory),
                    (true, true) if !m.children(&dst).is_empty() => {
                        return Err(VfsError::DirectoryNotEmpty);
                    }
                    _ => {}
                }
                m.remove_tree(&dst);
            }
            let moved: Vec<(Key, MNode)> = m
                .nodes
                .iter()
                .filter(|(k, _)| k.starts_with(&src))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            m.remove_tree(&src);
            for (k, v) in moved {
                let mut nk = dst.clone();
                nk.extend_from_slice(&k[src.len()..]);
                m.nodes.insert(nk, v);
            }
            Ok(Out::Unit)
        }
        Op::Restart => Ok(Out::Unit),
    }
}

async fn real_apply(fx: &mut Fx, a: &Actor, op: &Op) -> Result<Out, VfsError> {
    let cwd = VPath::root();
    let v = fx.vfs.clone();
    match op {
        Op::Read(p) => v
            .read(a, &cwd, p, 0, u64::MAX)
            .await
            .map(|b| Out::Bytes(b.to_vec())),
        Op::List(p) => v
            .list(a, &cwd, p)
            .await
            .map(|e| Out::Names(e.into_iter().map(|e| e.name).collect())),
        Op::Stat(p) => v
            .stat(a, &cwd, p, true)
            .await
            .map(|s| Out::Stat(s.file_type, s.size)),
        Op::WriteFile(p, d) => v.write_file(a, &cwd, p, d).await.map(Out::Size),
        Op::Write(p, o, d) => v.write(a, &cwd, p, *o, d, true).await.map(Out::Size),
        Op::Append(p, d) => v.append(a, &cwd, p, d, false).await.map(Out::Size),
        Op::Truncate(p, n) => v.truncate(a, &cwd, p, *n).await.map(Out::Size),
        Op::Mkdir(p) => v.mkdir(a, &cwd, p, None).await.map(|()| Out::Unit),
        Op::Unlink(p) => v.unlink(a, &cwd, p).await.map(|()| Out::Unit),
        Op::Rmdir(p) => v.rmdir(a, &cwd, p).await.map(|()| Out::Unit),
        Op::RemoveAll(p) => v.remove_all(a, &cwd, p).await.map(|()| Out::Unit),
        Op::Rename(s, d, r) => v
            .rename(a, &cwd, s, d, RenameOptions { replace: *r })
            .await
            .map(|()| Out::Unit),
        Op::Restart => {
            // No explicit persist: write-through must already have saved everything.
            *fx = fx.restart();
            Ok(Out::Unit)
        }
    }
}

/// The model's tree in the dump format: (path, type, content).
fn model_dump(m: &Model) -> Vec<(String, FileType, Option<Vec<u8>>)> {
    let mut out: Vec<_> = m
        .nodes
        .iter()
        .filter(|(k, _)| !k.is_empty())
        .map(|(k, v)| {
            let path = format!("/{}", k.join("/"));
            match v {
                MNode::Dir => (path, FileType::Dir, None),
                MNode::File(c) => (path, FileType::File, Some(c.clone())),
            }
        })
        .collect();
    out.sort_by(|x, y| x.0.cmp(&y.0));
    out
}

async fn real_dump(fx: &Fx, a: &Actor) -> Vec<(String, FileType, Option<Vec<u8>>)> {
    fx.dump(a)
        .await
        .into_iter()
        .map(|(p, s, c)| (p, s.file_type, c))
        .collect()
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn check(mode: WorldMode, ops: Vec<Op>) {
    runtime().block_on(async {
        let mut fx = Fx::with(MANIFEST, config("fs-model", mode));
        let mut model = Model::new();
        let a = actor("a");
        let pristine = real_dump(&fx, &actor("pristine")).await;
        assert_eq!(pristine, model_dump(&model));
        for (i, op) in ops.iter().enumerate() {
            let want = model_apply(&mut model, op);
            let got = real_apply(&mut fx, &a, op).await;
            assert_eq!(got, want, "step {i}: {op:?}");
            fx.vfs.check_invariants(&a).await.unwrap();
        }
        assert_eq!(real_dump(&fx, &a).await, model_dump(&model));
        if mode == WorldMode::Private {
            assert_eq!(
                real_dump(&fx, &actor("b")).await,
                pristine,
                "other actors see the base"
            );
        }
    });
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn private_overlay_matches_the_model(ops in prop::collection::vec(op(), 1..40)) {
        check(WorldMode::Private, ops);
    }

    #[test]
    fn shared_overlay_matches_the_model(ops in prop::collection::vec(op(), 1..25)) {
        check(WorldMode::Shared, ops);
    }
}
