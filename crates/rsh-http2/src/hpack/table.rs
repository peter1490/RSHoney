//! HPACK static table (RFC 7541 Appendix A) and dynamic table (RFC 7541 §4).

use std::collections::VecDeque;

use bytes::Bytes;

/// Per-entry overhead counted in the dynamic table size (RFC 7541 §4.1).
pub const ENTRY_OVERHEAD: usize = 32;

/// The static table, index 1 first.
pub const STATIC_TABLE: [(&str, &str); 61] = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

/// Number of static entries; dynamic indices start after it.
pub const STATIC_LEN: usize = STATIC_TABLE.len();

/// Static entry at 1-based `index`.
pub fn static_entry(index: usize) -> Option<(&'static str, &'static str)> {
    STATIC_TABLE.get(index.checked_sub(1)?).copied()
}

/// Lowest static index whose name and value both match.
pub fn static_exact(name: &[u8], value: &[u8]) -> Option<usize> {
    STATIC_TABLE
        .iter()
        .position(|(n, v)| n.as_bytes() == name && v.as_bytes() == value)
        .map(|i| i + 1)
}

/// Lowest static index whose name matches.
pub fn static_name(name: &[u8]) -> Option<usize> {
    STATIC_TABLE
        .iter()
        .position(|(n, _)| n.as_bytes() == name)
        .map(|i| i + 1)
}

/// The dynamic table: newest entry first, size accounted as in RFC 7541 §4.1.
#[derive(Clone, Debug, Default)]
pub struct DynamicTable {
    entries: VecDeque<(Bytes, Bytes)>,
    size: usize,
    max_size: usize,
}

impl DynamicTable {
    /// An empty table with the given maximum size.
    pub fn new(max_size: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            size: 0,
            max_size,
        }
    }

    /// Current size in octets (entries plus overhead).
    pub fn size(&self) -> usize {
        self.size
    }

    /// Current maximum size.
    pub fn max_size(&self) -> usize {
        self.max_size
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when the table holds no entry.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Changes the maximum size, evicting as needed.
    pub fn set_max_size(&mut self, max_size: usize) {
        self.max_size = max_size;
        self.evict_to(max_size);
    }

    fn evict_to(&mut self, limit: usize) {
        while self.size > limit {
            match self.entries.pop_back() {
                Some((n, v)) => {
                    self.size = self.size.saturating_sub(n.len() + v.len() + ENTRY_OVERHEAD);
                }
                None => {
                    self.size = 0;
                }
            }
        }
    }

    /// Size an entry would occupy.
    pub fn entry_size(name: &[u8], value: &[u8]) -> usize {
        name.len()
            .saturating_add(value.len())
            .saturating_add(ENTRY_OVERHEAD)
    }

    /// Inserts an entry at the front, evicting older ones. An entry larger than the maximum
    /// size empties the table and is not added (RFC 7541 §4.4).
    pub fn insert(&mut self, name: Bytes, value: Bytes) {
        let sz = Self::entry_size(&name, &value);
        if sz > self.max_size {
            self.entries.clear();
            self.size = 0;
            return;
        }
        self.evict_to(self.max_size - sz);
        self.size += sz;
        self.entries.push_front((name, value));
    }

    /// Entry at 0-based dynamic position (0 = newest).
    pub fn get(&self, pos: usize) -> Option<&(Bytes, Bytes)> {
        self.entries.get(pos)
    }

    /// Position of the newest entry matching name and value.
    pub fn find_exact(&self, name: &[u8], value: &[u8]) -> Option<usize> {
        self.entries
            .iter()
            .position(|(n, v)| n[..] == *name && v[..] == *value)
    }

    /// Position of the newest entry matching the name.
    pub fn find_name(&self, name: &[u8]) -> Option<usize> {
        self.entries.iter().position(|(n, _)| n[..] == *name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_lookups() {
        assert_eq!(static_entry(1), Some((":authority", "")));
        assert_eq!(static_entry(61), Some(("www-authenticate", "")));
        assert_eq!(static_entry(0), None);
        assert_eq!(static_entry(62), None);
        assert_eq!(static_exact(b":status", b"200"), Some(8));
        assert_eq!(static_exact(b":status", b"302"), None);
        assert_eq!(static_name(b":status"), Some(8));
        assert_eq!(static_name(b"server"), Some(54));
    }

    #[test]
    fn eviction_and_oversize() {
        let mut t = DynamicTable::new(100);
        t.insert(Bytes::from_static(b"aaaa"), Bytes::from_static(b"bbbb")); // 40
        t.insert(Bytes::from_static(b"cccc"), Bytes::from_static(b"dddd")); // 80
        assert_eq!(t.size(), 80);
        t.insert(Bytes::from_static(b"eeee"), Bytes::from_static(b"ffff")); // evicts oldest
        assert_eq!(t.len(), 2);
        assert_eq!(t.get(1).map(|e| &e.0[..]), Some(&b"cccc"[..]));
        t.insert(Bytes::from(vec![b'x'; 80]), Bytes::new()); // 112 > 100: clears
        assert!(t.is_empty());
        assert_eq!(t.size(), 0);
        t.insert(Bytes::from_static(b"a"), Bytes::from_static(b"b"));
        t.set_max_size(0);
        assert!(t.is_empty());
    }
}
