//! The bytes of world files that have no text of their own.
//!
//! A generated world describes most files by name, type and size only. Their content is made
//! on demand by [`FillerStore`] (a `rsh_vfs::BlobStore`): deterministic bytes of the declared
//! size, seeded from the world, the tree and the path, so that every service of a decoy, and
//! every decoy of the same world, gives the same bytes for the same file. Only the digests are
//! computed at build time; the bytes made last are kept, node-wide, up to
//! [`MAX_CACHED_BYTES`].
//!
//! The bytes are filler: a format signature (PDF, ZIP container, JPEG, PNG) and random data,
//! or words for text types. They are not real documents.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, LazyLock};

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_base::BoxFuture;
use rsh_vfs::{BlobStore, MemoryBlobStore, Sha256, StoreError};
use sha2::Digest as _;

/// Digests kept in the process.
const MAX_CACHED_DIGESTS: usize = 200_000;
/// Most bytes of generated content kept in the process for re-reads.
pub const MAX_CACHED_BYTES: usize = 64 << 20;
/// Words text files are made of.
const WORDS: &[&str] = &[
    "account",
    "action",
    "agenda",
    "amount",
    "approval",
    "archive",
    "audit",
    "balance",
    "batch",
    "budget",
    "change",
    "client",
    "closing",
    "contract",
    "cost",
    "date",
    "delivery",
    "department",
    "draft",
    "entry",
    "estimate",
    "figure",
    "file",
    "follow",
    "forecast",
    "invoice",
    "issue",
    "item",
    "meeting",
    "minutes",
    "month",
    "note",
    "number",
    "office",
    "order",
    "payment",
    "period",
    "plan",
    "policy",
    "process",
    "project",
    "quarter",
    "quote",
    "reference",
    "report",
    "request",
    "review",
    "schedule",
    "service",
    "site",
    "status",
    "summary",
    "supplier",
    "support",
    "system",
    "task",
    "team",
    "total",
    "update",
    "vendor",
    "version",
];

/// What the bytes of one file look like.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FillKind {
    /// Random bytes after the signature.
    Binary,
    /// Lines of words.
    Text,
    /// Comma-separated rows.
    Csv,
}

/// How one file is made.
#[derive(Clone, Debug)]
pub struct Filler {
    /// Seed (see [`seed_of`]).
    pub seed: [u8; 32],
    /// Size in bytes.
    pub size: u64,
    /// Shape.
    pub kind: FillKind,
    /// Leading bytes.
    pub magic: Arc<[u8]>,
}

/// The kind of the extension `ext` (lower case) and its standard format signature.
pub fn kind_of_extension(ext: &str) -> (FillKind, &'static [u8]) {
    match ext {
        "txt" | "log" | "md" | "ini" | "cfg" | "conf" | "json" | "xml" | "html" | "htm" | "yml"
        | "yaml" | "eml" | "sql" | "ps1" | "sh" | "bat" | "cmd" => (FillKind::Text, b""),
        "csv" | "tsv" => (FillKind::Csv, b""),
        "pdf" => (FillKind::Binary, b"%PDF-1.7\n"),
        "zip" | "docx" | "xlsx" | "pptx" | "odt" | "ods" | "odp" | "jar" => {
            (FillKind::Binary, b"PK\x03\x04")
        }
        "jpg" | "jpeg" => (FillKind::Binary, b"\xff\xd8\xff\xe0"),
        "png" => (FillKind::Binary, b"\x89PNG\r\n\x1a\n"),
        "gif" => (FillKind::Binary, b"GIF89a"),
        _ => (FillKind::Binary, b""),
    }
}

/// The seed of one file: everything that identifies its content.
pub fn seed_of(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = sha2::Sha256::new();
    h.update(b"rsh-farm/world-filler/v1");
    for p in parts {
        h.update(u64::try_from(p.len()).unwrap_or(u64::MAX).to_be_bytes());
        h.update(p);
    }
    h.finalize().into()
}

/// A small deterministic generator (xorshift64*).
struct Rng(u64);

impl Rng {
    fn new(seed: &[u8; 32]) -> Self {
        let mut s = [0u8; 8];
        for (i, b) in s.iter_mut().enumerate() {
            *b = seed.get(i).copied().unwrap_or(0);
        }
        Self(u64::from_le_bytes(s) | 1)
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn word(&mut self) -> &'static str {
        let n = u64::try_from(WORDS.len()).unwrap_or(1).max(1);
        let i = usize::try_from(self.next() % n).unwrap_or(0);
        WORDS.get(i).copied().unwrap_or("note")
    }
}

/// The bytes of `f`.
pub fn generate(f: &Filler) -> Vec<u8> {
    let size = usize::try_from(f.size).unwrap_or(usize::MAX);
    let mut out = Vec::with_capacity(size.min(64 << 20));
    out.extend_from_slice(f.magic.get(..size.min(f.magic.len())).unwrap_or_default());
    let mut rng = Rng::new(&f.seed);
    match f.kind {
        FillKind::Binary => {
            while out.len() < size {
                let chunk = rng.next().to_le_bytes();
                let take = size.saturating_sub(out.len()).min(chunk.len());
                out.extend_from_slice(chunk.get(..take).unwrap_or_default());
            }
        }
        FillKind::Text => {
            let mut in_line = 0u32;
            while out.len() < size {
                let w = rng.word();
                out.extend_from_slice(w.as_bytes());
                in_line = in_line.saturating_add(1);
                if in_line >= 9 {
                    out.extend_from_slice(b".\n");
                    in_line = 0;
                } else {
                    out.push(b' ');
                }
            }
        }
        FillKind::Csv => {
            out.extend_from_slice(b"reference,item,amount,status\n");
            let mut row = 1u64;
            while out.len() < size {
                let line = format!(
                    "{row},{},{}.{:02},{}\n",
                    rng.word(),
                    rng.next() % 10_000,
                    rng.next() % 100,
                    rng.word()
                );
                out.extend_from_slice(line.as_bytes());
                row = row.saturating_add(1);
            }
        }
    }
    out.truncate(size);
    out
}

/// Digests by everything that goes into the bytes: seed, size, shape and signature.
static DIGESTS: LazyLock<Mutex<HashMap<[u8; 32], Sha256>>> = LazyLock::new(Mutex::default);

/// Everything that goes into the bytes of `f`, in one value.
fn key_of(f: &Filler) -> [u8; 32] {
    seed_of(&[&f.seed, &f.size.to_le_bytes(), &[f.kind as u8], &f.magic])
}

/// The bytes made last, the least recently read dropped first.
#[derive(Default)]
struct Recent {
    by_key: HashMap<[u8; 32], (u64, Bytes)>,
    /// Last read → key.
    order: BTreeMap<u64, [u8; 32]>,
    bytes: usize,
    clock: u64,
}

impl Recent {
    fn tick(&mut self) -> u64 {
        self.clock = self.clock.saturating_add(1);
        self.clock
    }

    fn get(&mut self, key: &[u8; 32]) -> Option<Bytes> {
        let now = self.tick();
        let (seen, bytes) = self.by_key.get_mut(key)?;
        self.order.remove(seen);
        *seen = now;
        let bytes = bytes.clone();
        self.order.insert(now, *key);
        Some(bytes)
    }

    fn keep(&mut self, key: [u8; 32], bytes: Bytes) {
        // One file never takes more than a quarter of the room.
        if bytes.len() > MAX_CACHED_BYTES / 4 || self.by_key.contains_key(&key) {
            return;
        }
        while self.bytes.saturating_add(bytes.len()) > MAX_CACHED_BYTES {
            let Some((_, oldest)) = self.order.pop_first() else {
                break;
            };
            if let Some((_, gone)) = self.by_key.remove(&oldest) {
                self.bytes = self.bytes.saturating_sub(gone.len());
            }
        }
        let now = self.tick();
        self.bytes = self.bytes.saturating_add(bytes.len());
        self.by_key.insert(key, (now, bytes));
        self.order.insert(now, key);
    }
}

static RECENT: LazyLock<Mutex<Recent>> = LazyLock::new(Mutex::default);

/// The bytes of `f`, shared by whoever reads the same file while they are kept.
pub fn bytes_of(f: &Filler) -> Bytes {
    let key = key_of(f);
    if let Some(b) = RECENT.lock().get(&key) {
        return b;
    }
    let bytes = Bytes::from(generate(f));
    RECENT.lock().keep(key, bytes.clone());
    bytes
}

/// The digest of `f`'s bytes.
pub fn digest_of(f: &Filler) -> Sha256 {
    let key = key_of(f);
    if let Some(d) = DIGESTS.lock().get(&key) {
        return *d;
    }
    let digest = Sha256::digest(&generate(f));
    let mut cache = DIGESTS.lock();
    if cache.len() >= MAX_CACHED_DIGESTS {
        cache.clear();
    }
    cache.insert(key, digest);
    digest
}

/// The blob store of a world's files.
#[derive(Debug)]
pub struct FillerStore {
    files: HashMap<Sha256, Filler>,
    inner: MemoryBlobStore,
}

impl Default for FillerStore {
    fn default() -> Self {
        Self::new()
    }
}

impl FillerStore {
    /// An empty store.
    pub fn new() -> Self {
        Self {
            files: HashMap::new(),
            // As a filesystem without a store: nothing is externalised.
            inner: MemoryBlobStore::new(0),
        }
    }

    /// Adds a file; the digest it is read by.
    pub fn add(&mut self, f: Filler) -> Sha256 {
        let d = digest_of(&f);
        self.files.insert(d, f);
        d
    }

    /// How the file read by `sha256` is made, when it is one of this store.
    pub fn filler(&self, sha256: &Sha256) -> Option<&Filler> {
        self.files.get(sha256)
    }

    /// Number of files.
    pub fn len(&self) -> usize {
        self.files.len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }
}

impl BlobStore for FillerStore {
    fn get<'a>(&'a self, sha256: &'a Sha256) -> BoxFuture<'a, Result<Option<Bytes>, StoreError>> {
        match self.files.get(sha256) {
            Some(f) => {
                let bytes = bytes_of(f);
                Box::pin(async move { Ok(Some(bytes)) })
            }
            None => self.inner.get(sha256),
        }
    }

    fn put(&self, data: Bytes) -> BoxFuture<'_, Result<Sha256, StoreError>> {
        self.inner.put(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filler(size: u64, kind: FillKind, magic: &[u8]) -> Filler {
        Filler {
            seed: seed_of(&[b"world", b"tree", b"a/b.pdf"]),
            size,
            kind,
            magic: Arc::from(magic),
        }
    }

    #[test]
    fn bytes_have_the_declared_size_and_are_the_same_every_time() {
        for kind in [FillKind::Binary, FillKind::Text, FillKind::Csv] {
            for size in [0, 1, 3, 40, 4096] {
                let f = filler(size, kind, b"%PDF-1.7\n");
                let a = generate(&f);
                assert_eq!(a.len() as u64, size, "{kind:?}");
                assert_eq!(a, generate(&f));
                assert_eq!(Sha256::digest(&a), digest_of(&f));
            }
        }
        let f = filler(64, FillKind::Binary, b"%PDF-1.7\n");
        assert!(generate(&f).starts_with(b"%PDF-1.7\n"));
    }

    #[test]
    fn different_files_have_different_bytes() {
        let a = filler(256, FillKind::Binary, b"");
        let mut b = a.clone();
        b.seed = seed_of(&[b"world", b"tree", b"a/c.pdf"]);
        assert_ne!(generate(&a), generate(&b));
    }

    #[tokio::test]
    async fn the_store_serves_what_it_was_told_of() {
        let mut s = FillerStore::new();
        let f = filler(100, FillKind::Text, b"");
        let d = s.add(f.clone());
        let got = s.get(&d).await.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(got.as_deref(), Some(generate(&f).as_slice()));
        let none = s.get(&Sha256::digest(b"other")).await;
        assert_eq!(none.unwrap_or_else(|e| panic!("{e}")), None);
    }

    #[test]
    fn bytes_read_again_are_kept_and_the_room_is_bounded() {
        let one = |n: u64, size: u64| Filler {
            seed: seed_of(&[b"kept", &n.to_le_bytes()]),
            size,
            kind: FillKind::Binary,
            magic: Arc::from(&b""[..]),
        };
        let small = one(0, 1000);
        let first = bytes_of(&small);
        assert_eq!(first.as_ref(), generate(&small).as_slice());
        // The same buffer: not made again.
        assert_eq!(bytes_of(&small).as_ptr(), first.as_ptr());

        let mut recent = Recent::default();
        let block = Bytes::from(vec![0u8; MAX_CACHED_BYTES / 4]);
        for i in 0..10u8 {
            recent.keep([i; 32], block.clone());
            assert!(recent.bytes <= MAX_CACHED_BYTES);
            assert_eq!(recent.by_key.len(), recent.order.len());
        }
        assert!(recent.get(&[9; 32]).is_some(), "the last one");
        assert!(recent.get(&[0; 32]).is_none(), "the first one went");
        recent.keep([42; 32], Bytes::from(vec![0u8; MAX_CACHED_BYTES / 4 + 1]));
        assert!(recent.get(&[42; 32]).is_none(), "too large to keep");
    }

    proptest::proptest! {
        #[test]
        fn any_seed_and_size_fill_exactly(seed in proptest::array::uniform32(0u8..), size in 0u64..5000) {
            let f = Filler { seed, size, kind: FillKind::Csv, magic: Arc::from(&b"x"[..]) };
            proptest::prop_assert_eq!(generate(&f).len() as u64, size);
        }
    }
}
