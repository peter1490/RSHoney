//! Per-twin disks on the host: a private copy of an image, and the free space the driver keeps.
//!
//! The source of a copy is only ever opened for reading. A copy shares its blocks with the
//! source when the file system can (`FICLONE`: XFS, btrfs) and otherwise holds the source's
//! data and keeps its holes (`SEEK_DATA` / `SEEK_HOLE`). Both calls block: run them off the
//! async runtime.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, fchown};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use rustix::fs::{Advice, SeekFrom, fadvise, ioctl_ficlone, seek, statvfs};

use crate::id::TwinId;

const MIB: u64 = 1024 * 1024;

/// Data is copied in steps of this size; a cancelled copy stops at the next one.
const STEP: u64 = 8 * MIB;

/// How a copy was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Copied {
    /// The blocks are shared with the source until one side writes them.
    Shared,
    /// The copy has blocks of its own for the source's data, and the source's holes.
    Sparse,
}

fn cancelled(cancel: &AtomicBool) -> io::Result<()> {
    if cancel.load(Ordering::SeqCst) {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "the twin is being destroyed",
        ));
    }
    Ok(())
}

/// Fills the empty file `dst` with the content of `src`.
fn copy_content(src: &File, dst: &File, cancel: &AtomicBool) -> io::Result<Copied> {
    cancelled(cancel)?;
    if ioctl_ficlone(dst, src).is_ok() {
        return Ok(Copied::Shared);
    }
    copy_sparse(src, dst, cancel)?;
    Ok(Copied::Sparse)
}

/// Copies the data of `src` into `dst` at the same offsets, leaving its holes unwritten, and
/// gives `dst` the length of `src`.
fn copy_sparse(src: &File, dst: &File, cancel: &AtomicBool) -> io::Result<()> {
    let len = src.metadata()?.len();
    let mut pos = 0u64;
    while pos < len {
        cancelled(cancel)?;
        let data = match seek(src, SeekFrom::Data(pos)) {
            Ok(at) => at,
            // Nothing but a hole up to the end.
            Err(rustix::io::Errno::NXIO) => break,
            Err(e) => return Err(e.into()),
        };
        let hole = seek(src, SeekFrom::Hole(data))?;
        let mut at = data;
        while at < hole {
            cancelled(cancel)?;
            seek(src, SeekFrom::Start(at))?;
            seek(dst, SeekFrom::Start(at))?;
            let (mut from, mut to) = (src.take(hole.saturating_sub(at).min(STEP)), dst);
            let n = io::copy(&mut from, &mut to)?;
            if n == 0 {
                break;
            }
            at = at.saturating_add(n);
        }
        pos = hole.max(pos.saturating_add(1));
    }
    dst.set_len(len)
}

/// Writes the copy out and drops it and its source from the page cache. A copy of an image
/// would otherwise fill the host's memory with them, and a guest that starts on a host with
/// no free memory gets small pages and boots several times slower.
fn drop_from_cache(src: &File, dst: &File) -> io::Result<()> {
    // Only pages that are written out can be dropped.
    dst.sync_data()?;
    // Advice: a file system may not take it.
    let _ = fadvise(src, 0, None, Advice::DontNeed);
    let _ = fadvise(dst, 0, None, Advice::DontNeed);
    Ok(())
}

/// Makes `dst`, a new file readable and writable by its owner only, as a copy of the open
/// image `src`, and gives it to `owner` (uid, gid) when one is named.
pub(crate) fn private_copy(
    src: &File,
    dst: &Path,
    owner: Option<(u32, u32)>,
    cancel: &AtomicBool,
) -> io::Result<Copied> {
    let out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dst)?;
    let how = copy_content(src, &out, cancel)?;
    if how == Copied::Sparse {
        cancelled(cancel)?;
        drop_from_cache(src, &out)?;
    }
    if let Some((uid, gid)) = owner {
        fchown(&out, Some(uid), Some(gid))?;
    }
    Ok(how)
}

/// Opens an image for reading; anything that is not a regular file is refused.
pub(crate) fn open_image(path: &Path) -> io::Result<(File, std::fs::Metadata)> {
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::other(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    Ok((file, meta))
}

/// Bytes the file system holding `dir` has free for an unprivileged writer.
fn free_bytes(dir: &Path) -> io::Result<u64> {
    let v = statvfs(dir)?;
    Ok(v.f_bavail.saturating_mul(v.f_frsize))
}

/// One file of a live twin that may still take space.
#[derive(Debug)]
struct Claim {
    path: PathBuf,
    /// The most the file can come to hold.
    size: u64,
    /// Its blocks are (or may be) shared with another file: every write can take new space.
    shared: bool,
}

impl Claim {
    /// Space the file does not hold yet and may come to.
    fn outstanding(&self) -> u64 {
        if self.shared {
            return self.size;
        }
        let held = std::fs::symlink_metadata(&self.path)
            .map(|m| m.blocks().saturating_mul(512))
            .unwrap_or(0);
        self.size.saturating_sub(held)
    }
}

/// Why a claim was refused.
#[derive(Debug, thiserror::Error)]
pub(crate) enum SpaceError {
    #[error(
        "not enough free space in {dir}: {free} MiB free, {need} MiB needed \
         ({reserve} MiB reserve, {others} MiB the disks of other twins may still take, \
         {this} MiB for this file)"
    )]
    Full {
        dir: String,
        free: u64,
        need: u64,
        reserve: u64,
        others: u64,
        this: u64,
    },
    #[error("cannot read the free space of {0}: {1}")]
    Unknown(String, io::Error),
}

/// What the driver's own files may still take on the host, so that no twin is made that the
/// file system cannot hold to the end: a twin is compromised and will fill its disk.
#[derive(Debug, Default)]
pub(crate) struct Ledger {
    claims: parking_lot::Mutex<HashMap<TwinId, Vec<Claim>>>,
}

impl Ledger {
    /// Claims up to `size` bytes for the file about to be made at `path`, unless the file
    /// system of its directory cannot take that and every other claim and still keep
    /// `reserve` bytes free. A `shared` file (a copy that may share blocks) can take its
    /// whole size again.
    pub(crate) fn claim(
        &self,
        id: &TwinId,
        path: &Path,
        size: u64,
        shared: bool,
        reserve: u64,
    ) -> Result<(), SpaceError> {
        let dir = path.parent().unwrap_or(path);
        let name = dir.display().to_string();
        // Held across the check, so that two twins do not count the same free space.
        let mut claims = self.claims.lock();
        let free = free_bytes(dir).map_err(|e| SpaceError::Unknown(name.clone(), e))?;
        let others = claims
            .values()
            .flatten()
            .fold(0u64, |sum, c| sum.saturating_add(c.outstanding()));
        let need = reserve.saturating_add(others).saturating_add(size);
        if free < need {
            return Err(SpaceError::Full {
                dir: name,
                free: free / MIB,
                need: need.div_ceil(MIB),
                reserve: reserve / MIB,
                others: others.div_ceil(MIB),
                this: size.div_ceil(MIB),
            });
        }
        claims.entry(id.clone()).or_default().push(Claim {
            path: path.to_owned(),
            size,
            shared,
        });
        Ok(())
    }

    /// The file at `path` turned out to have blocks of its own.
    pub(crate) fn own_blocks(&self, id: &TwinId, path: &Path) {
        if let Some(claims) = self.claims.lock().get_mut(id) {
            for c in claims.iter_mut().filter(|c| c.path == path) {
                c.shared = false;
            }
        }
    }

    /// The twin's files are gone.
    pub(crate) fn release(&self, id: &TwinId) {
        self.claims.lock().remove(id);
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::FileExt;

    use rsh_base::TestEnv;

    use super::*;

    /// A 64 MiB image with two short runs of data and holes around them.
    fn image(dir: &Path) -> PathBuf {
        let path = dir.join("image");
        let f = File::create(&path).expect("image");
        f.set_len(64 * MIB).expect("size");
        f.write_all_at(b"first", 4 * MIB).expect("data");
        f.write_all_at(&vec![0x5a; 3 * MIB as usize], 40 * MIB)
            .expect("data");
        f.sync_all().expect("sync");
        path
    }

    fn held(path: &Path) -> u64 {
        std::fs::metadata(path).expect("metadata").blocks() * 512
    }

    #[test]
    fn a_copy_keeps_content_length_and_holes() {
        let dir = tempfile::tempdir().expect("dir");
        let source = image(dir.path());
        let before = std::fs::read(&source).expect("read");
        let (src, meta) = open_image(&source).expect("open");
        assert_eq!(meta.len(), 64 * MIB);
        let dst = dir.path().join("copy");
        let how = private_copy(&src, &dst, None, &AtomicBool::new(false)).expect("copy");
        let after = std::fs::read(&dst).expect("read");
        assert_eq!(after.len(), before.len());
        assert!(after == before, "content differs");
        assert!(held(&dst) < 16 * MIB, "holes lost: {}", held(&dst));
        assert_eq!(
            std::fs::metadata(&dst).expect("metadata").mode() & 0o777,
            0o600
        );
        // Writing the copy leaves the source alone, shared blocks or not.
        let out = OpenOptions::new().write(true).open(&dst).expect("open");
        out.write_all_at(b"changed", 4 * MIB).expect("write");
        assert!(std::fs::read(&source).expect("read") == before);
        eprintln!("copied: {how:?}");
        // The copy is made once: an existing file is not written over.
        assert!(private_copy(&src, &dst, None, &AtomicBool::new(false)).is_err());
    }

    /// Bytes of `path` in the page cache, as `mincore` tells it; `None` without python3.
    fn resident(path: &Path) -> Option<u64> {
        const SCRIPT: &str = "
import ctypes, mmap, os, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t] + [ctypes.c_int] * 3 + [ctypes.c_long]
libc.mincore.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p]
fd = os.open(sys.argv[1], os.O_RDONLY)
size = os.fstat(fd).st_size
at = libc.mmap(None, size, mmap.PROT_READ, mmap.MAP_SHARED, fd, 0)
assert at != ctypes.c_void_p(-1).value, ctypes.get_errno()
vector = ctypes.create_string_buffer((size + mmap.PAGESIZE - 1) // mmap.PAGESIZE)
assert libc.mincore(at, size, vector) == 0, ctypes.get_errno()
print(sum(b & 1 for b in vector.raw) * mmap.PAGESIZE)
";
        let out = std::process::Command::new("python3")
            .args(["-I", "-c", SCRIPT])
            .arg(path)
            .output()
            .ok()?;
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().parse().ok()
    }

    #[test]
    fn a_copy_and_its_source_leave_the_page_cache() {
        let Ok(dir) = tempfile::tempdir_in("/var/tmp") else {
            eprintln!("skipped: no /var/tmp");
            return;
        };
        // A memory file system (tmpfs) is the page cache itself: the test needs a disk.
        if rustix::fs::statfs(dir.path()).is_ok_and(|s| s.f_type == 0x0102_1994) {
            eprintln!("skipped: /var/tmp is in memory");
            return;
        }
        let source = dir.path().join("image");
        let f = File::create(&source).expect("image");
        f.write_all_at(&vec![0x5a; 16 * MIB as usize], 0)
            .expect("data");
        f.sync_all().expect("sync");
        let Some(before) = resident(&source) else {
            eprintln!("skipped: no python3");
            return;
        };
        assert!(before >= 16 * MIB, "written data is cached: {before}");
        let (src, _) = open_image(&source).expect("open");
        let dst = dir.path().join("copy");
        let how = private_copy(&src, &dst, None, &AtomicBool::new(false)).expect("copy");
        if how == Copied::Shared {
            eprintln!("skipped: a shared copy reads nothing");
            return;
        }
        for path in [&source, &dst] {
            let left = resident(path).expect("python3");
            assert!(left < MIB, "{}: {left} bytes cached", path.display());
        }
    }

    #[test]
    fn a_file_that_is_all_hole_copies() {
        let dir = tempfile::tempdir().expect("dir");
        let source = dir.path().join("empty");
        File::create(&source)
            .expect("file")
            .set_len(8 * MIB)
            .expect("size");
        let (src, _) = open_image(&source).expect("open");
        let dst = dir.path().join("copy");
        private_copy(&src, &dst, None, &AtomicBool::new(false)).expect("copy");
        assert_eq!(std::fs::metadata(&dst).expect("metadata").len(), 8 * MIB);
        assert!(held(&dst) < MIB);
    }

    #[test]
    fn a_cancelled_copy_stops_and_a_directory_is_not_an_image() {
        let dir = tempfile::tempdir().expect("dir");
        let source = image(dir.path());
        let (src, _) = open_image(&source).expect("open");
        let e = private_copy(&src, &dir.path().join("copy"), None, &AtomicBool::new(true))
            .expect_err("cancelled");
        assert_eq!(e.kind(), io::ErrorKind::Interrupted);
        assert!(open_image(dir.path()).is_err());
    }

    #[test]
    fn claims_add_up_until_the_space_is_refused() {
        let dir = tempfile::tempdir().expect("dir");
        let env = TestEnv::default();
        let (a, b) = (TwinId::generate(&env), TwinId::generate(&env));
        let ledger = Ledger::default();
        let free = free_bytes(dir.path()).expect("statvfs");
        let path = |n: &str| dir.path().join(n);
        // More than there is.
        let e = ledger
            .claim(&a, &path("a"), free.saturating_mul(2), false, 0)
            .expect_err("too big");
        assert!(e.to_string().contains("not enough free space"), "{e}");
        // The reserve counts.
        assert!(
            ledger
                .claim(&a, &path("a"), MIB, false, free.saturating_mul(2))
                .is_err()
        );
        // Another twin's unwritten disk counts too.
        let most = free / 10 * 6;
        ledger.claim(&a, &path("a"), most, false, 0).expect("first");
        assert!(ledger.claim(&b, &path("b"), most, false, 0).is_err());
        // Once the file holds its data, only the rest is outstanding.
        std::fs::write(path("a"), vec![1u8; MIB as usize]).expect("write");
        assert!(ledger.claims.lock()[&a][0].outstanding() <= most - MIB);
        // Shared blocks can all be written again.
        ledger.claims.lock().get_mut(&a).expect("a")[0].shared = true;
        assert_eq!(ledger.claims.lock()[&a][0].outstanding(), most);
        ledger.own_blocks(&a, &path("a"));
        assert!(ledger.claims.lock()[&a][0].outstanding() < most);
        ledger.release(&a);
        ledger.claim(&b, &path("b"), most, false, 0).expect("freed");
    }
}
