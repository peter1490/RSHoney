//! Runs the scenarios of `reference/scenarios.txt` on rsh-vfs and compares every result
//! with what Linux did on ext4 (`fixtures/captured-linux/results.txt`, written by
//! `reference/capture.sh`). Each scenario runs twice: with its files in the base tree and
//! with its files made by operations in the overlay. Every difference has to be listed in
//! [`DIFFERENCES`] with its reason, and a listed difference that no longer happens fails
//! the test.

mod common;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use common::{UNIX, config};
use rsh_base::TestEnv;
use rsh_vfs::*;

const SCENARIOS: &str = include_str!("reference/scenarios.txt");
const RESULTS: &str = include_str!("fixtures/captured-linux/results.txt");

/// `(scenario, operation number from 0, result of rsh-vfs, why it differs)`.
const DIFFERENCES: &[(&str, usize, &str, &str)] = &[
    (
        "link_symlink",
        1,
        "2",
        "`link` follows a symbolic link in the source (AT_SYMLINK_FOLLOW, as SMB and FTP need); link(2) links the symlink itself",
    ),
    ("link_symlink", 3, "EINVAL", "as above"),
    ("link_dangling", 0, "ENOENT", "as above"),
    ("link_dangling", 1, "ENOENT", "as above"),
    (
        "read_write_only",
        1,
        "EACCES",
        "VfsError has no bad-descriptor kind: a handle used against its mode is refused",
    ),
    ("write_read_only", 1, "EACCES", "as above"),
    (
        "read_after_close",
        2,
        "EINVAL",
        "VfsError has no bad-descriptor kind: a closed handle is an invalid argument (SMB maps it to a stale handle)",
    ),
    ("write_after_close", 2, "EINVAL", "as above"),
    ("close_twice", 2, "EINVAL", "as above"),
    (
        "atime_follow",
        3,
        "same",
        "following a link does not move its access time: every link a path passes through (/bin among them) would be copied up",
    ),
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Layer {
    Base,
    Overlay,
}

struct Scenario {
    name: String,
    setup: Vec<Vec<String>>,
    ops: Vec<Vec<String>>,
}

fn scenarios() -> Vec<Scenario> {
    let split = |part: &str| -> Vec<Vec<String>> {
        part.split(';')
            .map(|op| op.split_whitespace().map(str::to_owned).collect::<Vec<_>>())
            .filter(|op| !op.is_empty())
            .collect()
    };
    SCENARIOS
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(|l| {
            let mut parts = l.splitn(3, '|');
            let mut next = || parts.next().expect("three fields");
            Scenario {
                name: next().trim().to_owned(),
                setup: split(next()),
                ops: split(next()),
            }
        })
        .collect()
}

/// The captured results of one section (`ext4 relatime`, …).
fn captured(section: &str) -> BTreeMap<&'static str, Vec<&'static str>> {
    let header = format!("== {section}");
    let mut lines = RESULTS.lines().skip_while(|l| *l != header);
    lines.next();
    lines
        .take_while(|l| !l.starts_with("== "))
        .map(|l| {
            let (name, results) = l.split_once(' ').expect("name and results");
            (name, results.split(',').collect())
        })
        .collect()
}

fn errno(e: VfsError) -> String {
    match e {
        VfsError::NotFound | VfsError::ParentNotFound => "ENOENT",
        VfsError::NotADirectory => "ENOTDIR",
        VfsError::IsADirectory => "EISDIR",
        VfsError::AlreadyExists => "EEXIST",
        VfsError::DirectoryNotEmpty => "ENOTEMPTY",
        VfsError::PermissionDenied => "EACCES",
        VfsError::NotPermitted => "EPERM",
        VfsError::ReadOnlyFilesystem => "EROFS",
        VfsError::NameTooLong => "ENAMETOOLONG",
        VfsError::TooManySymlinks => "ELOOP",
        VfsError::InvalidArgument => "EINVAL",
        VfsError::Busy => "EBUSY",
        _ => "other",
    }
    .to_owned()
}

fn status<T>(r: Result<T, VfsError>) -> String {
    r.map_or_else(errno, |_| "ok".to_owned())
}

fn data(r: Result<bytes::Bytes, VfsError>) -> String {
    r.map_or_else(errno, |b| format!("ok:{}", String::from_utf8_lossy(&b)))
}

/// A YAML manifest holding the scenario's files under `/w`.
fn manifest(setup: &[Vec<String>]) -> Manifest {
    let mut m = Manifest::from_yaml(UNIX).expect("fixture");
    let mut yaml = String::from("- { path: /w, type: dir }\n");
    for op in setup {
        let a: Vec<&str> = op.iter().map(String::as_str).collect();
        match a.as_slice() {
            ["file", p, content] => writeln!(
                yaml,
                "- {{ path: /w/{p}, type: file, content: {{ inline: \"{content}\" }} }}"
            ),
            ["dir", p] => writeln!(yaml, "- {{ path: /w/{p}, type: dir }}"),
            ["sym", target, p] => writeln!(
                yaml,
                "- {{ path: /w/{p}, type: symlink, target: \"{target}\" }}"
            ),
            ["hard", target, p] => writeln!(
                yaml,
                "- {{ path: /w/{p}, type: hardlink, target: /w/{target} }}"
            ),
            other => panic!("setup {other:?}"),
        }
        .expect("string");
    }
    m.entries = serde_yaml_ng::from_str(&yaml).expect("entries");
    m
}

fn times(atime: i64, mtime: i64) -> SetTimes {
    SetTimes {
        atime: Some(Timestamp::from_unix(atime)),
        mtime: Some(Timestamp::from_unix(mtime)),
        btime: None,
    }
}

async fn run(s: &Scenario, layer: Layer, atime: AtimeMode) -> Vec<String> {
    let env = Arc::new(TestEnv::new(1_800_000_000, 1));
    let read_only = s.name.starts_with("ro_");
    let manifest = match layer {
        Layer::Base => manifest(&s.setup),
        Layer::Overlay => manifest(&[]),
    };
    let base = Arc::new(BaseTree::from_manifest(manifest).expect("tree"));
    let mut cfg = config("reference", WorldMode::Private);
    cfg.atime = atime;
    cfg.read_only = read_only;
    cfg.ttl.idle_secs = None;
    let vfs = Vfs::builder(base, cfg, env.clone()).build().expect("vfs");
    let actor = Actor::new("a").with_session("s");
    let cwd = vfs
        .chdir(&actor, &vfs.default_cwd(), "/w")
        .await
        .expect("cwd");
    // The base tree is older than anything done in the scenario.
    env.advance(Duration::from_secs(10));
    if layer == Layer::Overlay {
        for op in &s.setup {
            let a: Vec<&str> = op.iter().map(String::as_str).collect();
            match a.as_slice() {
                ["file", p, content] => {
                    vfs.write_file(&actor, &cwd, p, content.as_bytes())
                        .await
                        .expect("file");
                }
                ["dir", p] => vfs.mkdir(&actor, &cwd, p, None).await.expect("dir"),
                ["sym", target, p] => vfs.symlink(&actor, &cwd, target, p).await.expect("sym"),
                ["hard", target, p] => vfs.link(&actor, &cwd, target, p).await.expect("hard"),
                other => panic!("setup {other:?}"),
            }
        }
        env.advance(Duration::from_secs(10));
    }

    // name -> (handle, position, append)
    let mut handles: HashMap<String, (Option<FileHandle>, u64, bool)> = HashMap::new();
    let mut marks: HashMap<String, Timestamp> = HashMap::new();
    let mut out = Vec::new();
    for op in &s.ops {
        let a: Vec<&str> = op.iter().map(String::as_str).collect();
        let result = match a.as_slice() {
            ["link", from, to] => status(vfs.link(&actor, &cwd, from, to).await),
            ["unlink", p] => status(vfs.unlink(&actor, &cwd, p).await),
            ["rmdir", p] => status(vfs.rmdir(&actor, &cwd, p).await),
            ["mkdir", p] => status(vfs.mkdir(&actor, &cwd, p, None).await),
            ["rename", from, to] => status(
                vfs.rename(&actor, &cwd, from, to, RenameOptions { replace: true })
                    .await,
            ),
            ["symlink", target, p] => status(vfs.symlink(&actor, &cwd, target, p).await),
            ["truncate", p, n] => status(
                vfs.truncate(&actor, &cwd, p, n.parse().expect("size"))
                    .await,
            ),
            ["open", h, p, flags] => {
                let has = |c| flags.contains(c);
                let opts = OpenOptions {
                    read: has('r'),
                    write: has('w'),
                    append: has('a'),
                    create: has('c'),
                    exclusive: has('x'),
                    truncate: has('t'),
                    mode: None,
                };
                match vfs.open(&actor, &cwd, p, opts).await {
                    Ok((handle, _)) => {
                        handles.insert((*h).to_owned(), (Some(handle), 0, has('a')));
                        "ok".to_owned()
                    }
                    Err(e) => errno(e),
                }
            }
            ["read", h, n] => {
                let (handle, pos, _) = handles.get_mut(*h).expect("handle");
                let handle = handle.as_ref().expect("opened");
                let r = vfs
                    .read_at(&actor, handle, *pos, n.parse().expect("length"))
                    .await;
                if let Ok(b) = &r {
                    *pos += b.len() as u64;
                }
                data(r)
            }
            ["write", h, text] => {
                let (handle, pos, append) = handles.get_mut(*h).expect("handle");
                let handle = handle.as_ref().expect("opened");
                let at = (!*append).then_some(*pos);
                let r = vfs.write_at(&actor, handle, at, text.as_bytes()).await;
                if r.is_ok() {
                    *pos += text.len() as u64;
                }
                status(r)
            }
            ["pwrite", h, at, text] => {
                let (handle, _, _) = handles.get(*h).expect("handle");
                let handle = handle.as_ref().expect("opened");
                status(
                    vfs.write_at(
                        &actor,
                        handle,
                        Some(at.parse().expect("offset")),
                        text.as_bytes(),
                    )
                    .await,
                )
            }
            ["ftrunc", h, n] => {
                let (handle, _, _) = handles.get(*h).expect("handle");
                let handle = handle.as_ref().expect("opened");
                status(vfs.set_len(&actor, handle, n.parse().expect("size")).await)
            }
            ["close", h] => {
                let (handle, _, _) = handles.get(*h).expect("handle");
                let handle = handle.as_ref().expect("opened");
                status(vfs.close(&actor, handle).await)
            }
            ["fnlink", h] => {
                let (handle, _, _) = handles.get(*h).expect("handle");
                let handle = handle.as_ref().expect("opened");
                vfs.stat_handle(&actor, handle)
                    .await
                    .map_or_else(errno, |s| s.nlink.to_string())
            }
            ["cat", p] => data(vfs.read(&actor, &cwd, p, 0, 1 << 16).await),
            ["nlink", p] => vfs
                .stat(&actor, &cwd, p, false)
                .await
                .map_or_else(errno, |s| s.nlink.to_string()),
            ["size", p] => vfs
                .stat(&actor, &cwd, p, false)
                .await
                .map_or_else(errno, |s| s.size.to_string()),
            ["same", x, y] => {
                let x = vfs.stat(&actor, &cwd, x, false).await;
                let y = vfs.stat(&actor, &cwd, y, false).await;
                match (x, y) {
                    (Ok(x), Ok(y)) if x.meta.inode == y.meta.inode => "yes".to_owned(),
                    _ => "no".to_owned(),
                }
            }
            ["readlink", p] => vfs
                .read_link(&actor, &cwd, p)
                .await
                .map_or_else(errno, |t| format!("ok:{t}")),
            ["ls", p] => vfs.list(&actor, &cwd, p).await.map_or_else(errno, |e| {
                let names: Vec<&str> = e.iter().map(|d| d.name.as_str()).collect();
                format!("ok:{}", names.join("+"))
            }),
            // Old access and modification times; the change time is now.
            ["old", p] => status(
                vfs.set_times(&actor, &cwd, p, times(1000, 2000), true)
                    .await,
            ),
            ["sleep"] => {
                env.advance(Duration::from_secs(2));
                "ok".to_owned()
            }
            ["mark", p] => match vfs.stat(&actor, &cwd, p, false).await {
                Ok(s) => {
                    marks.insert((*p).to_owned(), s.meta.atime);
                    "ok".to_owned()
                }
                Err(e) => errno(e),
            },
            ["moved", p] => vfs
                .stat(&actor, &cwd, p, false)
                .await
                .map_or_else(errno, |s| {
                    let same = marks.get(*p) == Some(&s.meta.atime);
                    if same { "same" } else { "moved" }.to_owned()
                }),
            other => panic!("operation {other:?}"),
        };
        out.push(result);
    }
    vfs.check_invariants(&actor).await.expect("invariants");
    out
}

/// Runs every scenario that `selected` chooses under `atime` and lists the unexpected
/// differences from the capture and the listed ones that did not happen.
async fn compare(mode: &str, atime: AtimeMode, selected: fn(&str) -> bool) {
    let reference = captured(&format!("ext4 {mode}"));
    let listed: BTreeMap<(&str, usize), &str> = DIFFERENCES
        .iter()
        .map(|(name, at, got, _)| ((*name, *at), *got))
        .collect();
    let mut wrong = Vec::new();
    let mut ran = BTreeSet::new();
    for s in scenarios().iter().filter(|s| selected(&s.name)) {
        let want = reference
            .get(s.name.as_str())
            .unwrap_or_else(|| panic!("{}: not captured; run reference/capture.sh", s.name));
        assert_eq!(want.len(), s.ops.len(), "{}: stale capture", s.name);
        for layer in [Layer::Base, Layer::Overlay] {
            // A read-only file system cannot be filled through the overlay.
            if layer == Layer::Overlay && s.name.starts_with("ro_") {
                continue;
            }
            let got = run(s, layer, atime).await;
            for (at, (got, want)) in got.iter().zip(want).enumerate() {
                let expected = listed
                    .get(&(s.name.as_str(), at))
                    .copied()
                    // Without access times there is nothing about them to differ in.
                    .filter(|_| !(mode == "noatime" && only_atime(&s.name)));
                if expected.is_some() {
                    ran.insert((s.name.clone(), at));
                }
                if got.as_str() != expected.unwrap_or(want) {
                    wrong.push(format!(
                        "{mode} {layer:?} {}: operation {at} `{}` gave {got}, Linux {want}",
                        s.name,
                        s.ops[at].join(" "),
                    ));
                } else if expected == Some(*want) {
                    wrong.push(format!(
                        "{}: listed difference {at} does not differ",
                        s.name
                    ));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    for (name, at, ..) in DIFFERENCES
        .iter()
        .filter(|d| selected(d.0) && !(mode == "noatime" && only_atime(d.0)))
    {
        assert!(
            ran.contains(&((*name).to_owned(), *at)),
            "{name}: listed difference {at} names no operation"
        );
    }
}

fn not_atime(name: &str) -> bool {
    !name.starts_with("atime_")
}

fn only_atime(name: &str) -> bool {
    name.starts_with("atime_")
}

#[tokio::test]
async fn links_handles_and_errors_match_linux() {
    compare("relatime", AtimeMode::default(), not_atime).await;
}

#[tokio::test]
async fn access_times_match_relatime() {
    compare(
        "relatime",
        AtimeMode::Relatime {
            relatime_secs: 86_400,
        },
        only_atime,
    )
    .await;
}

#[tokio::test]
async fn access_times_match_strictatime() {
    compare("strictatime", AtimeMode::Strict, only_atime).await;
}

#[tokio::test]
async fn access_times_match_noatime() {
    compare("noatime", AtimeMode::Never, only_atime).await;
}
