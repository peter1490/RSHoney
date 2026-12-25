//! The per-process part of `/proc`, seen over the persona's filesystem: `/proc/self`, the
//! shell's own directory and those of the persona's processes, with `exe`, `cwd`, `cmdline`
//! and `comm`. It depends on who asks (`/proc/self/exe` is the program that reads it), so it
//! is answered here and never written into the actor's files.
//!
//! Every other path goes to the filesystem underneath unchanged.

use super::fs::{Appended, Creator, DirEntry, FileKind, FileMeta, FsError, ShellFs, VPath};

/// Most processes listed.
const MAX_PROCESSES: usize = 256;

/// One process of the persona.
#[derive(Clone, Debug)]
pub(super) struct Process {
    pub pid: u32,
    pub comm: String,
    /// The command line, its words separated by spaces.
    pub args: String,
}

/// The filesystem of a session with the process directories on top.
pub(super) struct ProcFs {
    inner: Box<dyn ShellFs>,
    /// The session shell's process id.
    pub pid: u32,
    /// The program that is running: what `/proc/self/exe` names.
    pub exe: VPath,
    /// The shell's own binary.
    pub shell_exe: VPath,
    /// The shell's working directory.
    pub cwd: VPath,
    /// The persona's other processes.
    pub processes: Vec<Process>,
    /// Time stamp of the entries.
    pub started: i64,
    /// Owner of the shell's entries.
    pub owner: (u32, u32),
}

/// A path inside a process directory.
enum Inside {
    /// `/proc/<pid>` itself.
    Dir(u32),
    Exe(u32),
    Cwd(u32),
    Cmdline(u32),
    Comm(u32),
}

impl ProcFs {
    pub(super) fn new(inner: Box<dyn ShellFs>, pid: u32) -> Self {
        Self {
            inner,
            pid,
            exe: VPath::root(),
            shell_exe: VPath::root(),
            cwd: VPath::root(),
            processes: Vec::new(),
            started: 0,
            owner: (0, 0),
        }
    }

    /// The filesystem underneath, to persist the actor's state.
    pub(super) fn into_inner(self) -> Box<dyn ShellFs> {
        self.inner
    }

    pub(super) fn set_processes(&mut self, processes: impl Iterator<Item = Process>) {
        self.processes = processes
            .filter(|p| p.pid != self.pid)
            .take(MAX_PROCESSES)
            .collect();
    }

    fn known(&self, pid: u32) -> bool {
        pid == self.pid || self.processes.iter().any(|p| p.pid == pid)
    }

    fn process(&self, pid: u32) -> Option<&Process> {
        self.processes.iter().find(|p| p.pid == pid)
    }

    /// What `path` names inside a process directory, with what follows a link.
    fn inside<'a>(&self, path: &'a VPath) -> Option<(Inside, bool, &'a [String])> {
        let c = path.components();
        if c.first().map(String::as_str) != Some("proc") {
            return None;
        }
        let who = c.get(1)?;
        let (pid, own) = match who.as_str() {
            "self" | "thread-self" => (self.pid, true),
            n if n.bytes().all(|b| b.is_ascii_digit()) => (n.parse().ok()?, false),
            _ => return None,
        };
        if !own && !self.known(pid) {
            return None;
        }
        let rest = c.get(3..).unwrap_or_default();
        let what = match c.get(2).map(String::as_str) {
            None => Inside::Dir(pid),
            Some("exe") => Inside::Exe(pid),
            Some("cwd") => Inside::Cwd(pid),
            Some("cmdline") if rest.is_empty() => Inside::Cmdline(pid),
            Some("comm") if rest.is_empty() => Inside::Comm(pid),
            _ => return None,
        };
        Some((what, own, rest))
    }

    /// Where the link `exe` or `cwd` of a process points.
    fn target(&self, what: &Inside, own: bool) -> Option<VPath> {
        match what {
            Inside::Exe(pid) if own => (!self.exe.is_root())
                .then(|| self.exe.clone())
                .or_else(|| (*pid == self.pid).then(|| self.shell_exe.clone())),
            Inside::Exe(pid) if *pid == self.pid => Some(self.shell_exe.clone()),
            Inside::Exe(pid) => {
                let first = self.process(*pid)?.args.split(' ').next()?;
                VPath::parse(first.strip_suffix(':').unwrap_or(first)).ok()
            }
            Inside::Cwd(pid) if *pid == self.pid => Some(self.cwd.clone()),
            Inside::Cwd(_) => Some(VPath::root()),
            _ => None,
        }
    }

    fn content(&self, what: &Inside, own: bool) -> Option<Vec<u8>> {
        let (pid, cmdline) = match what {
            Inside::Cmdline(pid) => (*pid, true),
            Inside::Comm(pid) => (*pid, false),
            _ => return None,
        };
        let shell = |path: &VPath| path.file_name().unwrap_or("sh").to_owned();
        let (name, args) = if pid == self.pid {
            let path = if own && !self.exe.is_root() {
                &self.exe
            } else {
                &self.shell_exe
            };
            let name = shell(path);
            (name.clone(), name)
        } else {
            let p = self.process(pid)?;
            (p.comm.clone(), p.args.clone())
        };
        Some(if cmdline {
            let mut data: Vec<u8> = args
                .bytes()
                .map(|b| if b == b' ' { 0 } else { b })
                .collect();
            data.push(0);
            data
        } else {
            let mut data = name.into_bytes();
            data.truncate(15);
            data.push(b'\n');
            data
        })
    }

    fn meta(&self, kind: FileKind, mode: u32, pid: u32, target: Option<String>) -> FileMeta {
        let (uid, gid) = if pid == self.pid { self.owner } else { (0, 0) };
        FileMeta {
            kind,
            mode,
            uid,
            gid,
            size: 0,
            mtime: self.started,
            nlink: if kind == FileKind::Dir { 9 } else { 1 },
            blocks: 0,
            target,
            rdev: None,
            inode: u64::from(pid) * 64 + u64::from(mode),
            attributes: None,
        }
    }

    /// Follows `exe` and `cwd`: the path underneath that `path` names, if it goes through
    /// one of them.
    fn through(&self, path: &VPath) -> Result<Option<VPath>, FsError> {
        let Some((what, own, rest)) = self.inside(path) else {
            return Ok(None);
        };
        if !matches!(what, Inside::Exe(_) | Inside::Cwd(_)) {
            return Ok(None);
        }
        let target = self.target(&what, own).ok_or(FsError::NotFound)?;
        if rest.is_empty() {
            return Ok(Some(target));
        }
        let joined = format!(
            "{}/{}",
            target.to_string().trim_end_matches('/'),
            rest.join("/")
        );
        VPath::parse(&joined)
            .map(Some)
            .map_err(|_| FsError::NotFound)
    }

    /// The meta of a path of a process directory that is not a followed link.
    fn own_meta(&self, path: &VPath) -> Option<Result<FileMeta, FsError>> {
        let (what, own, _) = self.inside(path)?;
        Some(match what {
            Inside::Dir(pid) => Ok(self.meta(FileKind::Dir, 0o555, pid, None)),
            Inside::Cmdline(pid) | Inside::Comm(pid) => match self.content(&what, own) {
                Some(_) => Ok(self.meta(FileKind::File, 0o444, pid, None)),
                None => Err(FsError::NotFound),
            },
            Inside::Exe(pid) | Inside::Cwd(pid) => match self.target(&what, own) {
                Some(t) => Ok(self.meta(FileKind::Symlink, 0o777, pid, Some(t.to_string()))),
                None => Err(FsError::NotFound),
            },
        })
    }

    /// Writing into a process directory is refused.
    fn guard(&self, path: &VPath) -> Result<(), FsError> {
        match self.inside(path) {
            Some(_) => Err(FsError::PermissionDenied),
            None => Ok(()),
        }
    }
}

impl ShellFs for ProcFs {
    fn stat(&self, path: &VPath) -> Result<FileMeta, FsError> {
        if let Some(to) = self.through(path)? {
            return self.inner.stat(&to);
        }
        match self.own_meta(path) {
            Some(m) => m,
            None => self.inner.stat(path),
        }
    }

    fn lstat(&self, path: &VPath) -> Result<FileMeta, FsError> {
        let link_itself = self.inside(path).is_some_and(|(what, _, rest)| {
            matches!(what, Inside::Exe(_) | Inside::Cwd(_)) && rest.is_empty()
        });
        if !link_itself && let Some(to) = self.through(path)? {
            return self.inner.lstat(&to);
        }
        match self.own_meta(path) {
            Some(m) => m,
            None => self.inner.lstat(path),
        }
    }

    fn canonicalize(&self, path: &VPath) -> Result<VPath, FsError> {
        if let Some(to) = self.through(path)? {
            return self.inner.canonicalize(&to);
        }
        match self.own_meta(path) {
            Some(m) => m.map(|_| path.clone()),
            None => self.inner.canonicalize(path),
        }
    }

    fn read(&self, path: &VPath, max: usize) -> Result<Vec<u8>, FsError> {
        if let Some(to) = self.through(path)? {
            return self.inner.read(&to, max);
        }
        match self.inside(path) {
            Some((what, own, _)) => match self.content(&what, own) {
                Some(data) if data.len() <= max => Ok(data),
                Some(_) => Err(FsError::TooLarge),
                None => Err(FsError::IsADirectory),
            },
            None => self.inner.read(path, max),
        }
    }

    fn read_dir(&self, path: &VPath) -> Result<Vec<DirEntry>, FsError> {
        if let Some(to) = self.through(path)? {
            return self.inner.read_dir(&to);
        }
        if let Some((what, own, _)) = self.inside(path) {
            let Inside::Dir(pid) = what else {
                return Err(FsError::NotADirectory);
            };
            let who = if own { "self" } else { "" };
            let base = match who {
                "self" => "/proc/self".to_owned(),
                _ => format!("/proc/{pid}"),
            };
            let mut entries = Vec::new();
            for name in ["cmdline", "comm", "cwd", "exe"] {
                if let Ok(p) = VPath::parse(&format!("{base}/{name}"))
                    && let Ok(meta) = self.lstat(&p)
                {
                    entries.push(DirEntry {
                        name: name.to_owned(),
                        meta,
                    });
                }
            }
            return Ok(entries);
        }
        let listed = self.inner.read_dir(path);
        if path.components() != ["proc".to_owned()] {
            return listed;
        }
        let mut entries = listed?;
        let mut pids: Vec<u32> = self.processes.iter().map(|p| p.pid).collect();
        pids.push(self.pid);
        for pid in pids {
            let name = pid.to_string();
            if entries.iter().all(|e| e.name != name) {
                entries.push(DirEntry {
                    name,
                    meta: self.meta(FileKind::Dir, 0o555, pid, None),
                });
            }
        }
        if entries.iter().all(|e| e.name != "self") {
            entries.push(DirEntry {
                name: "self".to_owned(),
                meta: self.meta(
                    FileKind::Symlink,
                    0o777,
                    self.pid,
                    Some(self.pid.to_string()),
                ),
            });
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    fn write(
        &mut self,
        path: &VPath,
        data: &[u8],
        append: bool,
        who: Creator,
    ) -> Result<(), FsError> {
        self.guard(path)?;
        self.inner.write(path, data, append, who)
    }

    fn append(
        &mut self,
        path: &VPath,
        data: &[u8],
        max: usize,
        who: Creator,
    ) -> Result<Appended, FsError> {
        self.guard(path)?;
        self.inner.append(path, data, max, who)
    }

    fn mkdir(&mut self, path: &VPath, who: Creator) -> Result<(), FsError> {
        self.guard(path)?;
        self.inner.mkdir(path, who)
    }

    fn remove(&mut self, path: &VPath, recursive: bool) -> Result<(), FsError> {
        self.guard(path)?;
        self.inner.remove(path, recursive)
    }

    fn remove_dir(&mut self, path: &VPath) -> Result<(), FsError> {
        self.guard(path)?;
        self.inner.remove_dir(path)
    }

    fn rename(&mut self, from: &VPath, to: &VPath) -> Result<(), FsError> {
        self.guard(from)?;
        self.guard(to)?;
        self.inner.rename(from, to)
    }

    fn set_mode(&mut self, path: &VPath, mode: u32) -> Result<(), FsError> {
        self.guard(path)?;
        self.inner.set_mode(path, mode)
    }

    fn set_owner(&mut self, path: &VPath, uid: u32, gid: u32) -> Result<(), FsError> {
        self.guard(path)?;
        self.inner.set_owner(path, uid, gid)
    }

    fn set_mtime(&mut self, path: &VPath, mtime: i64) -> Result<(), FsError> {
        self.guard(path)?;
        self.inner.set_mtime(path, mtime)
    }

    fn symlink(&mut self, target: &str, link: &VPath, who: Creator) -> Result<(), FsError> {
        self.guard(link)?;
        self.inner.symlink(target, link, who)
    }

    fn set_attributes(&mut self, path: &VPath, attributes: u32) -> Result<(), FsError> {
        self.guard(path)?;
        self.inner.set_attributes(path, attributes)
    }

    fn supports_links(&self) -> bool {
        self.inner.supports_links()
    }

    fn link(&mut self, existing: &VPath, new: &VPath) -> Result<(), FsError> {
        self.guard(existing)?;
        self.guard(new)?;
        self.inner.link(existing, new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shell::fs::{FsSpec, MemFs};
    use proptest::prelude::*;

    fn fs() -> ProcFs {
        let spec: FsSpec = serde_json::from_str(
            r#"{"default_mtime": 0, "entries": [
                {"path": "/usr", "kind": "dir", "mode": "0755"},
                {"path": "/usr/cat", "kind": "file", "mode": "0755", "content": "ELF"},
                {"path": "/proc", "kind": "dir", "mode": "0555"}]}"#,
        )
        .expect("spec");
        let mem = MemFs::from_spec(&spec, 1 << 20, 1000).expect("fs");
        let mut p = ProcFs::new(Box::new(mem), 100);
        p.exe = path("/usr/cat");
        p.set_processes(
            [Process {
                pid: 1,
                comm: "init".into(),
                args: "/sbin/init splash".into(),
            }]
            .into_iter(),
        );
        p
    }

    fn path(s: &str) -> VPath {
        VPath::parse(s).expect("path")
    }

    #[test]
    fn process_entries() {
        let p = fs();
        assert_eq!(p.read(&path("/proc/self/exe"), 64), Ok(b"ELF".to_vec()));
        assert_eq!(
            p.lstat(&path("/proc/self/exe")).map(|m| m.target),
            Ok(Some("/usr/cat".to_owned()))
        );
        assert_eq!(
            p.read(&path("/proc/1/cmdline"), 64),
            Ok(b"/sbin/init\0splash\0".to_vec())
        );
        assert_eq!(p.read(&path("/proc/1/comm"), 64), Ok(b"init\n".to_vec()));
        assert_eq!(p.read(&path("/proc/100/comm"), 64), Ok(b"sh\n".to_vec()));
        assert!(p.stat(&path("/proc/2/cmdline")).is_err());
        let listed: Vec<String> = p
            .read_dir(&path("/proc"))
            .expect("list")
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(listed, ["1", "100", "self"]);
    }

    #[test]
    fn writes_into_process_directories_are_refused() {
        let mut p = fs();
        assert_eq!(
            p.remove(&path("/proc/self/exe"), true),
            Err(FsError::PermissionDenied)
        );
        assert_eq!(
            p.set_mode(&path("/proc/1"), 0o777),
            Err(FsError::PermissionDenied)
        );
    }

    proptest! {
        #[test]
        fn arbitrary_paths_never_panic(s in "/proc/(self|[0-9]{0,12}|x)(/(exe|cwd|cmdline|comm|y|\\.\\.)){0,6}") {
            let p = fs();
            if let Ok(path) = VPath::parse(&s) {
                let _ = p.stat(&path);
                let _ = p.lstat(&path);
                let _ = p.read(&path, 64);
                let _ = p.read_dir(&path);
                let _ = p.canonicalize(&path);
            }
        }
    }
}
