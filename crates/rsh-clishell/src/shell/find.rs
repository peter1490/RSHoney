//! `find` over the virtual filesystem: the tests, operators and actions of the GNU and BusyBox
//! programs that shell sessions use. The walk is bounded by `max_tree_entries` and
//! `max_path_depth`, the expression by `MAX_NODES`.

use serde_json::Value as Json;

use super::fs::ShellFs as _;
use minijinja::value::Value;

use super::builtins::{apply_mode, x1};
use super::engine::{Outcome, ShellEngine, fnmatch_metered};
use super::fs::{FileKind, FileMeta, VPath};
use super::ls::mode_string;
use super::octets;
use crate::engine::{Interaction, Response};
use crate::event::ShellEvent;
use crate::timefmt;
use rsh_base::BoxFuture;

/// Words of an expression.
const MAX_NODES: usize = 512;
/// Paths one `-exec … {} +` gathers.
const BATCH: usize = 2048;

#[derive(Debug)]
enum Compare {
    Less(u64),
    Exact(u64),
    More(u64),
}

impl Compare {
    fn parse(s: &str) -> Option<Self> {
        if let Some(r) = s.strip_prefix('+') {
            r.parse().ok().map(Self::More)
        } else if let Some(r) = s.strip_prefix('-') {
            r.parse().ok().map(Self::Less)
        } else {
            s.parse().ok().map(Self::Exact)
        }
    }

    fn holds(&self, n: u64) -> bool {
        match self {
            Self::Less(x) => n < *x,
            Self::Exact(x) => n == *x,
            Self::More(x) => n > *x,
        }
    }
}

#[derive(Debug)]
enum Node {
    True,
    False,
    Not(Box<Node>),
    And(Box<Node>, Box<Node>),
    Or(Box<Node>, Box<Node>),
    Name {
        pattern: Vec<u8>,
        fold: bool,
    },
    Path {
        pattern: Vec<u8>,
        fold: bool,
    },
    Regex(regex::Regex),
    Type(Vec<char>),
    Perm {
        bits: u32,
        how: char,
    },
    User(Option<u32>),
    Group(Option<u32>),
    NoUser,
    NoGroup,
    Size {
        n: Compare,
        unit: u64,
    },
    Time {
        n: Compare,
        unit: u64,
    },
    Newer(i64),
    Links(Compare),
    Inum(Compare),
    Empty,
    Access(u32),
    Prune,
    Quit,
    Print(u8),
    Printf(Vec<u8>),
    Ls,
    Delete,
    Exec {
        words: Vec<Vec<u8>>,
        batch: bool,
        slot: usize,
    },
}

impl Node {
    fn acts(&self) -> bool {
        match self {
            Self::Print(_) | Self::Printf(_) | Self::Ls | Self::Delete | Self::Exec { .. } => true,
            Self::Not(a) => a.acts(),
            Self::And(a, b) | Self::Or(a, b) => a.acts() || b.acts(),
            _ => false,
        }
    }
}

/// What stops the expression being read: the text key and its argument.
struct Refused {
    key: &'static str,
    arg: String,
    test: String,
}

struct Reader<'a> {
    words: &'a [Vec<u8>],
    at: usize,
    nodes: usize,
    max_depth: usize,
    min_depth: usize,
    depth_first: bool,
    follow: bool,
    batches: usize,
    error: Option<Refused>,
}

impl Reader<'_> {
    fn peek(&self) -> Option<String> {
        self.words.get(self.at).map(|w| octets::decode(w))
    }

    fn take(&mut self) -> Option<Vec<u8>> {
        let w = self.words.get(self.at).cloned();
        self.at += usize::from(w.is_some());
        w
    }

    fn refuse(&mut self, key: &'static str, arg: impl Into<String>, test: impl Into<String>) {
        self.error.get_or_insert(Refused {
            key,
            arg: arg.into(),
            test: test.into(),
        });
    }
}

struct Entry {
    path: VPath,
    shown: String,
    name: String,
    meta: FileMeta,
    depth: usize,
    /// The starting point, for `%P` and `%H`.
    root: String,
}

#[derive(Default)]
struct Flags {
    prune: bool,
    quit: bool,
}

impl ShellEngine {
    fn parse_or(&self, r: &mut Reader<'_>, depth: usize) -> Node {
        let mut left = self.parse_and(r, depth);
        while r.error.is_none() && matches!(r.peek().as_deref(), Some("-o" | "-or")) {
            r.at += 1;
            let right = self.parse_and(r, depth);
            left = Node::Or(Box::new(left), Box::new(right));
        }
        left
    }

    fn parse_and(&self, r: &mut Reader<'_>, depth: usize) -> Node {
        let mut left = self.parse_not(r, depth);
        while r.error.is_none() {
            match r.peek().as_deref() {
                None | Some("-o" | "-or" | ")") => break,
                Some("-a" | "-and") => r.at += 1,
                _ => {}
            }
            let right = self.parse_not(r, depth);
            left = Node::And(Box::new(left), Box::new(right));
        }
        left
    }

    fn parse_not(&self, r: &mut Reader<'_>, depth: usize) -> Node {
        let mut negations = 0usize;
        while matches!(r.peek().as_deref(), Some("!" | "-not")) {
            r.at += 1;
            negations += 1;
        }
        let mut node = self.parse_primary(r, depth);
        if negations % 2 == 1 {
            node = Node::Not(Box::new(node));
        }
        node
    }

    #[allow(clippy::too_many_lines)]
    fn parse_primary(&self, r: &mut Reader<'_>, depth: usize) -> Node {
        r.nodes += 1;
        let Some(word) = r.take() else {
            r.refuse("expected_expression", "", "");
            return Node::True;
        };
        let word = octets::decode(&word);
        // What this `find` does not have is unknown to it, as any other word is.
        let lacking = self
            .d
            .option("find", "unsupported")
            .and_then(Json::as_array)
            .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(word.as_str())));
        if r.nodes > MAX_NODES || depth > 32 || lacking {
            r.refuse("unknown_predicate", word, "");
            return Node::True;
        }
        let argument = |r: &mut Reader<'_>| -> Option<String> {
            match r.take() {
                Some(a) => Some(octets::decode(&a)),
                None => {
                    r.refuse("missing_argument", word.clone(), "");
                    None
                }
            }
        };
        let test = word.trim_start_matches('-').to_owned();
        let number = |r: &mut Reader<'_>| -> Option<Compare> {
            let a = argument(r)?;
            let n = Compare::parse(&a);
            if n.is_none() {
                r.refuse("bad_argument", a, test.clone());
            }
            n
        };
        match word.as_str() {
            "(" => {
                let inner = self.parse_or(r, depth + 1);
                if r.peek().as_deref() == Some(")") {
                    r.at += 1;
                } else {
                    r.refuse("missing_paren", "(", "");
                }
                inner
            }
            "-name" | "-iname" => match argument(r) {
                Some(p) => Node::Name {
                    pattern: if word == "-iname" {
                        p.to_lowercase().into_bytes()
                    } else {
                        octets::encode(&p).into_owned()
                    },
                    fold: word == "-iname",
                },
                None => Node::True,
            },
            "-path" | "-ipath" | "-wholename" => match argument(r) {
                Some(p) => Node::Path {
                    pattern: if word == "-ipath" {
                        p.to_lowercase().into_bytes()
                    } else {
                        octets::encode(&p).into_owned()
                    },
                    fold: word == "-ipath",
                },
                None => Node::True,
            },
            "-regex" | "-iregex" => match argument(r) {
                Some(p) => {
                    let made = regex::RegexBuilder::new(&format!("^(?:{p})$"))
                        .case_insensitive(word == "-iregex")
                        .size_limit(1 << 18)
                        .build();
                    match made {
                        Ok(re) => Node::Regex(re),
                        Err(_) => {
                            r.refuse("bad_argument", p, test.clone());
                            Node::True
                        }
                    }
                }
                None => Node::True,
            },
            "-type" | "-xtype" => match argument(r) {
                Some(a) => {
                    let kinds: Vec<char> = a.split(',').filter_map(|k| k.chars().next()).collect();
                    if a.split(',')
                        .any(|k| k.chars().count() != 1 || !"bcdpflsD".contains(k))
                    {
                        r.refuse("bad_argument", a, test.clone());
                    }
                    Node::Type(kinds)
                }
                None => Node::True,
            },
            "-perm" => match argument(r) {
                Some(a) => {
                    let (how, spec) = match a.chars().next() {
                        Some(c @ ('-' | '/')) => (c, a.get(1..).unwrap_or_default()),
                        _ => ('=', a.as_str()),
                    };
                    match apply_mode(spec, 0, 0, false) {
                        Some(bits) => Node::Perm { bits, how },
                        None => {
                            r.refuse("bad_mode", a, test.clone());
                            Node::True
                        }
                    }
                }
                None => Node::True,
            },
            "-user" | "-uid" => match argument(r) {
                Some(a) => {
                    let id = self
                        .passwd
                        .iter()
                        .find(|u| u.name == a)
                        .map(|u| u.uid)
                        .or_else(|| a.parse().ok());
                    if id.is_none() {
                        r.refuse("unknown_user", a, "");
                    }
                    Node::User(id)
                }
                None => Node::True,
            },
            "-group" | "-gid" => match argument(r) {
                Some(a) => {
                    let id = self
                        .groups
                        .iter()
                        .find(|g| g.name == a)
                        .map(|g| g.gid)
                        .or_else(|| a.parse().ok());
                    if id.is_none() {
                        r.refuse("unknown_group", a, "");
                    }
                    Node::Group(id)
                }
                None => Node::True,
            },
            "-nouser" => Node::NoUser,
            "-nogroup" => Node::NoGroup,
            "-size" => match argument(r) {
                Some(a) => {
                    let (body, unit) = match a.chars().last() {
                        Some(c @ ('b' | 'c' | 'w' | 'k' | 'M' | 'G')) => (
                            a.get(..a.len() - c.len_utf8()).unwrap_or_default(),
                            match c {
                                'c' => 1,
                                'w' => 2,
                                'k' => 1024,
                                'M' => 1 << 20,
                                'G' => 1 << 30,
                                _ => 512,
                            },
                        ),
                        _ => (a.as_str(), 512),
                    };
                    match Compare::parse(body) {
                        Some(n) => Node::Size { n, unit },
                        None => {
                            r.refuse("bad_argument", a.clone(), test.clone());
                            Node::True
                        }
                    }
                }
                None => Node::True,
            },
            "-mtime" | "-atime" | "-ctime" => {
                number(r).map_or(Node::True, |n| Node::Time { n, unit: 86_400 })
            }
            "-mmin" | "-amin" | "-cmin" => {
                number(r).map_or(Node::True, |n| Node::Time { n, unit: 60 })
            }
            "-newer" => match argument(r) {
                Some(a) => match self.path(&a).and_then(|p| self.fs.stat(&p)) {
                    Ok(m) => Node::Newer(m.mtime),
                    Err(_) => {
                        r.refuse("newer_missing", a, "");
                        Node::True
                    }
                },
                None => Node::True,
            },
            "-links" => number(r).map_or(Node::True, Node::Links),
            "-inum" => number(r).map_or(Node::True, Node::Inum),
            "-empty" => Node::Empty,
            "-readable" => Node::Access(4),
            "-writable" => Node::Access(2),
            "-executable" => Node::Access(1),
            "-true" => Node::True,
            "-false" => Node::False,
            "-prune" => Node::Prune,
            "-quit" => Node::Quit,
            "-print" => Node::Print(b'\n'),
            "-print0" => Node::Print(0),
            "-printf" => argument(r).map_or(Node::True, |f| {
                Node::Printf(octets::encode(&f).into_owned())
            }),
            "-ls" => Node::Ls,
            "-delete" => {
                r.depth_first = true;
                Node::Delete
            }
            "-depth" => {
                r.depth_first = true;
                Node::True
            }
            "-xdev"
            | "-mount"
            | "-noleaf"
            | "-ignore_readdir_race"
            | "-warn"
            | "-nowarn"
            | "-daystart" => Node::True,
            "-follow" => {
                r.follow = true;
                Node::True
            }
            "-maxdepth" | "-mindepth" => {
                if let Some(a) = argument(r) {
                    match a.parse::<usize>() {
                        Ok(n) if word == "-maxdepth" => r.max_depth = n,
                        Ok(n) => r.min_depth = n,
                        Err(_) => r.refuse("bad_depth", a, test.clone()),
                    }
                }
                Node::True
            }
            "-exec" => {
                let mut words = Vec::new();
                let mut batch = false;
                let mut ended = false;
                while let Some(w) = r.take() {
                    if w == b";" {
                        ended = true;
                        break;
                    }
                    if w == b"+" && words.last().is_some_and(|l: &Vec<u8>| l == b"{}") {
                        batch = true;
                        ended = true;
                        break;
                    }
                    words.push(w);
                }
                if !ended || words.is_empty() {
                    r.refuse("missing_argument", "-exec", "");
                    return Node::True;
                }
                if batch {
                    words.pop();
                }
                let slot = r.batches;
                r.batches += 1;
                Node::Exec { words, batch, slot }
            }
            w if w.starts_with('-') => {
                r.refuse("unknown_predicate", word.clone(), "");
                Node::True
            }
            _ => {
                r.refuse("paths_first", word.clone(), "");
                Node::True
            }
        }
    }

    pub(super) async fn b_find(
        &mut self,
        name: &str,
        argv: &[Vec<u8>],
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Outcome {
        let mut words: &[Vec<u8>] = argv.get(1..).unwrap_or_default();
        let mut follow = false;
        while let Some((first, rest)) = words.split_first() {
            match first.as_slice() {
                b"-H" | b"-P" => {}
                b"-L" => follow = true,
                _ => break,
            }
            words = rest;
        }
        let split = words
            .iter()
            .position(|w| (w.len() > 1 && w.first() == Some(&b'-')) || w == b"(" || w == b"!")
            .unwrap_or(words.len());
        let (starts, expression) = words.split_at(split.min(words.len()));
        let mut reader = Reader {
            words: expression,
            at: 0,
            nodes: 0,
            max_depth: self.ctx.limits.max_path_depth,
            min_depth: 0,
            depth_first: false,
            follow,
            batches: 0,
            error: None,
        };
        let mut tree = if expression.is_empty() {
            Node::True
        } else {
            self.parse_or(&mut reader, 0)
        };
        if reader.error.is_none() && reader.at < expression.len() {
            let extra = reader.peek().unwrap_or_default();
            reader.refuse("paths_first", extra, "");
        }
        let mut o = Outcome::default();
        if let Some(e) = reader.error {
            let mut extra = x1("arg", e.arg);
            extra.insert("test", Value::from(e.test));
            if self.d.text(name, e.key).is_some() {
                self.say(&mut o, name, e.key, extra, 1, true, true);
            } else {
                self.say(&mut o, name, "unknown_predicate", extra, 1, true, true);
                o.missing = Some(crate::event::MissReason::UnsupportedArguments);
            }
            o.status = 1;
            return o;
        }
        if !tree.acts() {
            tree = Node::And(Box::new(tree), Box::new(Node::Print(b'\n')));
        }
        let starts: Vec<Vec<u8>> = if starts.is_empty() {
            vec![b".".to_vec()]
        } else {
            starts.to_vec()
        };
        let mut batches: Vec<Vec<Vec<u8>>> = vec![Vec::new(); reader.batches];
        let mut budget = self.ctx.limits.max_tree_entries;
        let mut quit = false;
        for start in starts.iter().take(64) {
            if quit {
                break;
            }
            let start = octets::decode(start);
            let Ok(root) = self.path(&start) else {
                continue;
            };
            let found = if reader.follow {
                self.fs.stat(&root)
            } else {
                self.fs.lstat(&root)
            };
            let meta = match found {
                Ok(m) => m,
                Err(e) => {
                    let key = if e.key() == "not_found" {
                        "no_such_file"
                    } else {
                        e.key()
                    };
                    self.fail_path(&mut o, name, key, &start, 1);
                    continue;
                }
            };
            let base = start.trim_end_matches('/');
            let base_name = if base.is_empty() {
                "/".to_owned()
            } else {
                base.rsplit('/').next().unwrap_or(base).to_owned()
            };
            // A frame: the entry, and whether its children were already pushed.
            let mut stack = vec![(
                Entry {
                    path: root,
                    shown: start.clone(),
                    name: base_name,
                    meta,
                    depth: 0,
                    root: start.clone(),
                },
                false,
            )];
            while let Some((entry, expanded)) = stack.pop() {
                if quit || self.stopped() || !self.ctx.meter.work(64) {
                    break;
                }
                let mut flags = Flags::default();
                let before = reader.depth_first && expanded;
                let now = !reader.depth_first || before || entry.meta.kind != FileKind::Dir;
                if now && entry.depth >= reader.min_depth && entry.depth <= reader.max_depth {
                    self.evaluate(
                        name,
                        &tree,
                        &entry,
                        &mut flags,
                        &mut batches,
                        &mut o,
                        out,
                        io,
                    )
                    .await;
                }
                if flags.quit {
                    quit = true;
                    break;
                }
                if expanded
                    || flags.prune && !reader.depth_first
                    || entry.meta.kind != FileKind::Dir
                    || entry.depth >= reader.max_depth
                {
                    continue;
                }
                let children = match self.fs.read_dir(&entry.path) {
                    Ok(c) => c,
                    Err(e) => {
                        self.fail_path(&mut o, name, e.key(), &entry.shown, 1);
                        Vec::new()
                    }
                };
                if !self.can(&entry.meta, 4) && self.user.uid != 0 {
                    self.fail_path(&mut o, name, "permission_denied", &entry.shown, 1);
                    continue;
                }
                if !self.pay_entries(children.len()) {
                    break;
                }
                let depth = entry.depth + 1;
                let parent = entry.path.clone();
                let shown = entry.shown.clone();
                let root_name = entry.root.clone();
                if reader.depth_first {
                    stack.push((entry, true));
                }
                for child in children.into_iter().rev() {
                    if budget == 0 {
                        break;
                    }
                    budget -= 1;
                    let path = parent.join(&child.name);
                    let meta = match reader.follow && child.meta.kind == FileKind::Symlink {
                        true => self.fs.stat(&path).unwrap_or(child.meta),
                        false => child.meta,
                    };
                    stack.push((
                        Entry {
                            shown: format!("{}/{}", shown.trim_end_matches('/'), child.name),
                            path,
                            name: child.name,
                            meta,
                            depth,
                            root: root_name.clone(),
                        },
                        false,
                    ));
                }
            }
        }
        self.run_batches(name, &tree, batches, &mut o, out, io)
            .await;
        o
    }

    #[allow(clippy::too_many_arguments)] // the walk's state, passed down the tree
    fn evaluate<'a>(
        &'a mut self,
        cmd: &'a str,
        node: &'a Node,
        e: &'a Entry,
        flags: &'a mut Flags,
        batches: &'a mut Vec<Vec<Vec<u8>>>,
        o: &'a mut Outcome,
        out: &'a mut Response,
        io: &'a mut dyn Interaction,
    ) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let m = &e.meta;
            match node {
                Node::True => true,
                Node::False => false,
                Node::Not(a) => !self.evaluate(cmd, a, e, flags, batches, o, out, io).await,
                Node::And(a, b) => {
                    self.evaluate(cmd, a, e, flags, batches, o, out, io).await
                        && !flags.quit
                        && self.evaluate(cmd, b, e, flags, batches, o, out, io).await
                }
                Node::Or(a, b) => {
                    self.evaluate(cmd, a, e, flags, batches, o, out, io).await
                        || !flags.quit && self.evaluate(cmd, b, e, flags, batches, o, out, io).await
                }
                Node::Name { pattern, fold } => {
                    let subject = if *fold {
                        e.name.to_lowercase().into_bytes()
                    } else {
                        octets::encode(&e.name).into_owned()
                    };
                    let active = vec![true; pattern.len()];
                    fnmatch_metered(pattern, &active, &subject, &self.ctx.meter)
                }
                Node::Path { pattern, fold } => {
                    let subject = if *fold {
                        e.shown.to_lowercase().into_bytes()
                    } else {
                        octets::encode(&e.shown).into_owned()
                    };
                    let active = vec![true; pattern.len()];
                    fnmatch_metered(pattern, &active, &subject, &self.ctx.meter)
                }
                Node::Regex(re) => re.is_match(&e.shown),
                Node::Type(kinds) => kinds.iter().any(|k| {
                    matches!(
                        (k, m.kind),
                        ('f', FileKind::File)
                            | ('d', FileKind::Dir)
                            | ('l', FileKind::Symlink)
                            | ('c', FileKind::CharDevice)
                            | ('b', FileKind::BlockDevice)
                            | ('p', FileKind::Fifo)
                            | ('s', FileKind::Socket)
                    )
                }),
                Node::Perm { bits, how } => {
                    let mode = m.mode & 0o7777;
                    match how {
                        '-' => mode & bits == *bits,
                        '/' => *bits == 0 || mode & bits != 0,
                        _ => mode == *bits,
                    }
                }
                Node::User(id) => Some(m.uid) == *id,
                Node::Group(id) => Some(m.gid) == *id,
                Node::NoUser => !self.passwd.iter().any(|u| u.uid == m.uid),
                Node::NoGroup => !self.groups.iter().any(|g| g.gid == m.gid),
                Node::Size { n, unit } => n.holds(m.size.div_ceil(*unit)),
                Node::Time { n, unit } => {
                    let age =
                        u64::try_from(self.ctx.now_secs().saturating_sub(m.mtime)).unwrap_or(0);
                    if *unit == 60 {
                        n.holds(age.div_ceil(60))
                    } else {
                        n.holds(age / unit)
                    }
                }
                Node::Newer(at) => m.mtime > *at,
                Node::Links(n) => n.holds(u64::from(m.nlink)),
                Node::Inum(n) => n.holds(m.inode),
                Node::Empty => match m.kind {
                    FileKind::File => m.size == 0,
                    FileKind::Dir => self.fs.read_dir(&e.path).is_ok_and(|d| d.is_empty()),
                    _ => false,
                },
                Node::Access(want) => self.can(m, *want),
                Node::Prune => {
                    flags.prune = true;
                    true
                }
                Node::Quit => {
                    flags.quit = true;
                    true
                }
                Node::Print(end) => {
                    self.find_write(o, &octets::encode(&e.shown), Some(*end));
                    true
                }
                Node::Printf(format) => {
                    let text = self.find_format(format, e);
                    self.find_write(o, &text, None);
                    true
                }
                Node::Ls => {
                    let line = self.find_ls(e);
                    self.find_write(o, &octets::encode(&line), Some(b'\n'));
                    true
                }
                Node::Delete => {
                    let kind = m.kind;
                    let removed = if e.shown == "." {
                        Ok(())
                    } else if kind == FileKind::Dir {
                        self.fs.remove_dir(&e.path)
                    } else {
                        self.fs.remove(&e.path, false)
                    };
                    match removed {
                        Ok(()) => {
                            if e.shown != "." {
                                self.ctx.emit(ShellEvent::FileDeleted {
                                    path: e.path.to_string(),
                                });
                            }
                            true
                        }
                        Err(err) => {
                            self.fail_path(o, cmd, "cannot_delete", &e.shown, 1);
                            let _ = err;
                            false
                        }
                    }
                }
                Node::Exec { words, batch, slot } => {
                    if *batch {
                        if let Some(list) = batches.get_mut(*slot)
                            && list.len() < BATCH
                        {
                            list.push(octets::encode(&e.shown).into_owned());
                        }
                        return true;
                    }
                    let argv: Vec<Vec<u8>> = words
                        .iter()
                        .map(|w| substitute_braces(w, &octets::encode(&e.shown)))
                        .collect();
                    self.find_exec(cmd, argv, o, out, io).await == 0
                }
            }
        })
    }

    async fn find_exec(
        &mut self,
        cmd: &str,
        argv: Vec<Vec<u8>>,
        o: &mut Outcome,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> i32 {
        if !self.spend() {
            return 1;
        }
        self.ctx.meter.give_turn().await;
        let first = argv.first().map(|w| octets::decode(w)).unwrap_or_default();
        if !self.runs(&first) {
            let mut extra = x1("arg", first);
            extra.insert("test", Value::from(""));
            self.say(o, cmd, "exec_missing", extra, 1, true, true);
            return 127;
        }
        let r = Box::pin(self.dispatch(argv, Some(Vec::new()), false, out, io)).await;
        if let Some(missing) = r.missing {
            o.missing = Some(missing);
        }
        o.delay_ms = o.delay_ms.saturating_add(r.delay_ms);
        let max = self.output_bound();
        for (from, to) in [(r.stdout, &mut o.stdout), (r.stderr, &mut o.stderr)] {
            let room = max.saturating_sub(to.len());
            to.extend_from_slice(from.get(..from.len().min(room)).unwrap_or_default());
        }
        r.status
    }

    async fn run_batches(
        &mut self,
        cmd: &str,
        tree: &Node,
        batches: Vec<Vec<Vec<u8>>>,
        o: &mut Outcome,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) {
        for (slot, list) in batches.into_iter().enumerate() {
            let Some(words) = batch_words(tree, slot) else {
                continue;
            };
            if list.is_empty() {
                continue;
            }
            let mut argv = words.clone();
            argv.extend(list);
            if self.find_exec(cmd, argv, o, out, io).await != 0 {
                o.status = 1;
            }
        }
    }

    fn find_write(&mut self, o: &mut Outcome, text: &[u8], end: Option<u8>) {
        let room = self.output_bound().saturating_sub(o.stdout.len());
        if room == 0 {
            return;
        }
        self.ctx.meter.work(text.len() as u64 / 16 + 1);
        o.stdout
            .extend_from_slice(text.get(..text.len().min(room)).unwrap_or_default());
        if let Some(e) = end {
            o.stdout.push(e);
        }
    }

    fn user_label(&self, uid: u32) -> String {
        self.passwd
            .iter()
            .find(|u| u.uid == uid)
            .map_or_else(|| uid.to_string(), |u| u.name.clone())
    }

    fn group_name_or_id(&self, gid: u32) -> String {
        self.groups
            .iter()
            .find(|g| g.gid == gid)
            .map_or_else(|| gid.to_string(), |g| g.name.clone())
    }

    fn date_text(&self, at: i64) -> String {
        let now = self.ctx.now_secs();
        let recent = now.saturating_sub(at) < 15_778_476 && at <= now + 3600;
        let format = if recent { "%b %e %H:%M" } else { "%b %e  %Y" };
        let tz = self
            .facts
            .get("tz_offset")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0);
        let zone = self.fact("tz_name").unwrap_or_else(|| "UTC".into());
        timefmt::strftime(at, format, tz, &zone, &self.d.dialect.locale)
    }

    fn find_ls(&self, e: &Entry) -> String {
        let m = &e.meta;
        let mut s = format!(
            "{:>9} {:>6} {:<10} {:>3} {:<8} {:<8} {:>8} {} {}",
            m.inode,
            m.blocks,
            mode_string(m),
            m.nlink,
            self.user_label(m.uid),
            self.group_name_or_id(m.gid),
            m.size,
            self.date_text(m.mtime),
            e.shown
        );
        if m.kind == FileKind::Symlink
            && let Some(t) = &m.target
        {
            s.push_str(" -> ");
            s.push_str(t);
        }
        s
    }

    fn find_format(&self, format: &[u8], e: &Entry) -> Vec<u8> {
        let m = &e.meta;
        let mut out = Vec::new();
        let mut it = format.iter().copied().peekable();
        while let Some(c) = it.next() {
            if out.len() > 1 << 16 {
                break;
            }
            match c {
                b'\\' => match it.next() {
                    Some(b'n') => out.push(b'\n'),
                    Some(b't') => out.push(b'\t'),
                    Some(b'0') => out.push(0),
                    Some(b'\\') => out.push(b'\\'),
                    Some(other) => out.extend([b'\\', other]),
                    None => out.push(b'\\'),
                },
                b'%' => {
                    let mut width = 0usize;
                    let mut left = false;
                    while let Some(&d) = it.peek() {
                        if d == b'-' && width == 0 {
                            left = true;
                        } else if d.is_ascii_digit() {
                            width = (width * 10 + usize::from(d - b'0')).min(256);
                        } else {
                            break;
                        }
                        it.next();
                    }
                    let value = match it.next() {
                        Some(b'p') => e.shown.clone(),
                        Some(b'f') => e.name.clone(),
                        Some(b'h') => match e.shown.rfind('/') {
                            Some(0) => String::new(),
                            Some(i) => e.shown.get(..i).unwrap_or_default().to_owned(),
                            None => ".".to_owned(),
                        },
                        Some(b'P') => e
                            .shown
                            .strip_prefix(e.root.as_str())
                            .unwrap_or_default()
                            .trim_start_matches('/')
                            .to_owned(),
                        Some(b'H') => e.root.clone(),
                        Some(b's') => m.size.to_string(),
                        Some(b'b') => m.blocks.saturating_mul(2).to_string(),
                        Some(b'k') => m.blocks.to_string(),
                        Some(b'm') => format!("{:o}", m.mode & 0o7777),
                        Some(b'M') => mode_string(m),
                        Some(b'u') => self.user_label(m.uid),
                        Some(b'g') => self.group_name_or_id(m.gid),
                        Some(b'U') => m.uid.to_string(),
                        Some(b'G') => m.gid.to_string(),
                        Some(b'i') => m.inode.to_string(),
                        Some(b'n') => m.nlink.to_string(),
                        Some(b'd') => e.depth.to_string(),
                        Some(b'l') => m.target.clone().unwrap_or_default(),
                        Some(b'y') => match m.kind {
                            FileKind::File => "f",
                            FileKind::Dir => "d",
                            FileKind::Symlink => "l",
                            FileKind::CharDevice => "c",
                            FileKind::BlockDevice => "b",
                            FileKind::Fifo => "p",
                            FileKind::Socket => "s",
                        }
                        .to_owned(),
                        Some(b't') => {
                            let zone = self.fact("tz_name").unwrap_or_else(|| "UTC".into());
                            timefmt::strftime(
                                m.mtime,
                                "%a %b %e %H:%M:%S.0000000000 %Y",
                                0,
                                &zone,
                                &self.d.dialect.locale,
                            )
                        }
                        Some(b'T' | b'A' | b'C') => match it.next() {
                            Some(b'@') => format!("{}.0000000000", m.mtime),
                            Some(k) => timefmt::strftime(
                                m.mtime,
                                &format!("%{}", char::from(k)),
                                0,
                                "UTC",
                                &self.d.dialect.locale,
                            ),
                            None => String::new(),
                        },
                        Some(b'%') => "%".to_owned(),
                        Some(other) => format!("%{}", char::from(other)),
                        None => "%".to_owned(),
                    };
                    let value = octets::encode(&value);
                    let pad = width.saturating_sub(value.len());
                    if !left {
                        out.extend(std::iter::repeat_n(b' ', pad));
                    }
                    out.extend_from_slice(&value);
                    if left {
                        out.extend(std::iter::repeat_n(b' ', pad));
                    }
                }
                other => out.push(other),
            }
        }
        out
    }
}

/// Each `{}` of `word` replaced by `path`.
fn substitute_braces(word: &[u8], path: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(word.len());
    let mut i = 0;
    while let Some(&c) = word.get(i) {
        if c == b'{' && word.get(i + 1) == Some(&b'}') {
            out.extend_from_slice(path);
            i += 2;
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

fn batch_words(node: &Node, slot: usize) -> Option<&Vec<Vec<u8>>> {
    match node {
        Node::Exec {
            words,
            batch: true,
            slot: s,
        } if *s == slot => Some(words),
        Node::Not(a) => batch_words(a, slot),
        Node::And(a, b) | Node::Or(a, b) => batch_words(a, slot).or_else(|| batch_words(b, slot)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{Compare, substitute_braces};

    #[test]
    fn numbers_compare_as_find_reads_them() {
        assert!(Compare::parse("+3").is_some_and(|c| c.holds(4) && !c.holds(3)));
        assert!(Compare::parse("-3").is_some_and(|c| c.holds(2) && !c.holds(3)));
        assert!(Compare::parse("3").is_some_and(|c| c.holds(3)));
        assert!(Compare::parse("x").is_none());
        assert_eq!(substitute_braces(b"a{}b{}", b"/p"), b"a/pb/p");
    }

    proptest::proptest! {
        #[test]
        fn braces_never_panic(word: Vec<u8>, path: Vec<u8>) {
            let _ = substitute_braces(&word, &path);
        }
    }
}
