//! Extended attributes (MS-FSCC 2.4.15) as a server keeps them: parsing the list a client
//! sends, the checks on its names, the limit on what a file holds, and the list sent back.
//!
//! The rules come from [`EaPersona`]; nothing here is a constant of a product.

use bytes::BufMut;

use crate::persona::EaPersona;

/// One attribute: its name (bytes as sent) and its value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Ea {
    pub(crate) name: Vec<u8>,
    pub(crate) value: Vec<u8>,
}

/// The attributes of one file in the order they are listed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct EaList {
    entries: Vec<Ea>,
    /// The name set first, which some servers keep at the head of the list.
    first: Option<Vec<u8>>,
}

/// Why a list sent by a client is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EaError {
    /// The buffer is not a `FILE_FULL_EA_INFORMATION` list.
    Malformed,
    /// A name holds a character that names may not.
    BadName,
    /// An empty name.
    EmptyName,
    /// A name the server keeps for itself.
    Protected,
    /// The file would hold more than it can.
    TooLarge,
}

/// The most entries one list is parsed into; more than any limit on stored bytes allows.
const MAX_ENTRIES: usize = 1024;

/// Parses a `FILE_FULL_EA_INFORMATION` list. A `NextEntryOffset` that points past the end of
/// the buffer ends the list; one that is not a multiple of four or points into the entry it
/// belongs to is an error.
pub(crate) fn parse(data: &[u8]) -> Result<Vec<Ea>, EaError> {
    let mut out = Vec::new();
    let mut at = 0usize;
    loop {
        let entry = data.get(at..).ok_or(EaError::Malformed)?;
        let next = crate::wire::le_u32(entry, 0).ok_or(EaError::Malformed)? as usize;
        let name_len = usize::from(*entry.get(5).ok_or(EaError::Malformed)?);
        let value_len = usize::from(crate::wire::le_u16(entry, 6).ok_or(EaError::Malformed)?);
        let name = entry
            .get(8..8usize.saturating_add(name_len))
            .ok_or(EaError::Malformed)?;
        let nul = 8usize.saturating_add(name_len);
        if entry.get(nul) != Some(&0) {
            return Err(EaError::Malformed);
        }
        let start = nul.saturating_add(1);
        let value = entry
            .get(start..start.saturating_add(value_len))
            .ok_or(EaError::Malformed)?;
        let used = start.saturating_add(value_len);
        if out.len() >= MAX_ENTRIES {
            return Err(EaError::TooLarge);
        }
        out.push(Ea {
            name: name.to_vec(),
            value: value.to_vec(),
        });
        if next == 0 {
            return Ok(out);
        }
        if !next.is_multiple_of(4) || next < used {
            return Err(EaError::Malformed);
        }
        at = at.checked_add(next).ok_or(EaError::Malformed)?;
        if at >= data.len() {
            return Ok(out);
        }
    }
}

/// Checks one name and returns it as it is stored (cut to the persona's length).
pub(crate) fn check_name(p: &EaPersona, name: &[u8]) -> Result<Vec<u8>, EaError> {
    if name.is_empty() {
        return Err(EaError::EmptyName);
    }
    let bad = name
        .iter()
        .any(|&b| b < 0x20 || p.invalid_name_chars.bytes().any(|c| c == b));
    if bad {
        return Err(EaError::BadName);
    }
    if p.protected_names
        .iter()
        .any(|n| n.as_bytes().eq_ignore_ascii_case(name))
        || p.protected_prefixes.iter().any(|n| {
            name.get(..n.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(n.as_bytes()))
        })
    {
        return Err(EaError::Protected);
    }
    let keep = name.len().min(usize::from(p.max_name_bytes));
    Ok(name.get(..keep).unwrap_or(name).to_vec())
}

impl EaList {
    /// Whether the file has no attribute.
    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Applies what a client sent, all of it or none: an entry with an empty value deletes the
    /// name, a name already there (in whatever case) keeps the case it was stored with.
    pub(crate) fn apply(&mut self, p: &EaPersona, changes: &[Ea]) -> Result<(), EaError> {
        let mut names = Vec::with_capacity(changes.len());
        for c in changes {
            names.push(check_name(p, &c.name)?);
        }
        let mut next = self.clone();
        for (name, c) in names.into_iter().zip(changes) {
            let at = next
                .entries
                .iter()
                .position(|e| e.name.eq_ignore_ascii_case(&name));
            match (at, c.value.is_empty()) {
                (Some(i), true) => {
                    let gone = next.entries.remove(i);
                    if next.first.as_ref().is_some_and(|f| *f == gone.name) {
                        next.first = None;
                    }
                }
                (Some(i), false) => {
                    if let Some(e) = next.entries.get_mut(i) {
                        e.value = c.value.clone();
                    }
                }
                (None, true) => {}
                (None, false) => {
                    if next.entries.is_empty() {
                        next.first = Some(name.clone());
                    }
                    next.entries.push(Ea {
                        name,
                        value: c.value.clone(),
                    });
                }
            }
        }
        if next.stored_bytes(p) > u64::from(p.max_list_bytes) {
            return Err(EaError::TooLarge);
        }
        next.order(p);
        *self = next;
        Ok(())
    }

    /// Whether an attribute of this name is in the list.
    pub(crate) fn has(&self, name: &[u8]) -> bool {
        self.entries
            .iter()
            .any(|e| e.name.eq_ignore_ascii_case(name))
    }

    /// What the list costs against the persona's limit.
    fn stored_bytes(&self, p: &EaPersona) -> u64 {
        let pad = |n: usize| n.div_ceil(4) as u64 * 4;
        self.entries
            .iter()
            .fold(u64::from(p.list_overhead), |total, e| {
                total
                    .saturating_add(u64::from(p.entry_overhead))
                    .saturating_add(pad(e.name.len()))
                    .saturating_add(pad(e.value.len()))
            })
    }

    fn order(&mut self, p: &EaPersona) {
        if !p.sort_by_name_after_first {
            return;
        }
        let first = self.first.clone();
        let high = usize::from(p.high_byte_sort_length.max(1));
        let length = |name: &[u8]| {
            name.iter().fold(0usize, |n, b| {
                n.saturating_add(if *b < 0x80 { 1 } else { high })
            })
        };
        self.entries.sort_by(|a, b| {
            let head = |e: &Ea| first.as_ref() != Some(&e.name);
            head(a)
                .cmp(&head(b))
                .then(length(&a.name).cmp(&length(&b.name)))
                .then(a.name.cmp(&b.name))
        });
    }

    /// The list as `FILE_FULL_EA_INFORMATION`: every entry but the last padded to four bytes.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let last = self.entries.len().saturating_sub(1);
        for (i, e) in self.entries.iter().enumerate() {
            let used = 9usize
                .saturating_add(e.name.len())
                .saturating_add(e.value.len());
            let padded = used.div_ceil(4) * 4;
            let next = if i == last { 0 } else { padded };
            out.put_u32_le(u32::try_from(next).unwrap_or(0));
            out.put_u8(0);
            out.put_u8(u8::try_from(e.name.len()).unwrap_or(0));
            out.put_u16_le(u16::try_from(e.value.len()).unwrap_or(0));
            out.put_slice(&e.name);
            out.put_u8(0);
            out.put_slice(&e.value);
            if i != last {
                out.resize(out.len() + (padded - used), 0);
            }
        }
        out
    }

    /// The `EaSize` of the file: the length of the list, 0 without any.
    pub(crate) fn size(&self) -> u32 {
        u32::try_from(self.encode().len()).unwrap_or(u32::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn persona() -> EaPersona {
        EaPersona {
            max_list_bytes: 4096,
            list_overhead: 36,
            entry_overhead: 16,
            max_name_bytes: 250,
            invalid_name_chars: "*?\"/\\:|<>,+=;[]".into(),
            protected_names: vec!["DOSATTRIB".into()],
            protected_prefixes: vec!["DosStream.".into()],
            sort_by_name_after_first: true,
            high_byte_sort_length: 2,
            bad_name_status: 0x8000_0013,
            list_too_large_status: 0xC000_007F,
            none_status: 0xC000_0052,
            allocation_bytes: 4096,
        }
    }

    fn ea(name: &str, value: &[u8]) -> Ea {
        Ea {
            name: name.as_bytes().to_vec(),
            value: value.to_vec(),
        }
    }

    #[test]
    fn a_name_keeps_its_case_and_an_empty_value_deletes() {
        let p = persona();
        let mut l = EaList::default();
        l.apply(&p, &[ea("Alpha", b"1234")]).unwrap();
        l.apply(&p, &[ea("GAMMA", b"z"), ea("Beta", b"xy")])
            .unwrap();
        let names: Vec<_> = l.entries.iter().map(|e| e.name.clone()).collect();
        assert_eq!(
            names,
            [b"Alpha".to_vec(), b"Beta".to_vec(), b"GAMMA".to_vec()]
        );
        l.apply(&p, &[ea("alpha", b"new")]).unwrap();
        assert_eq!(l.entries[0], ea("Alpha", b"new"));
        l.apply(&p, &[ea("ALPHA", b""), ea("nothing", b"")])
            .unwrap();
        assert_eq!(l.entries.len(), 2);
    }

    #[test]
    fn a_refused_change_changes_nothing() {
        let p = persona();
        let mut l = EaList::default();
        l.apply(&p, &[ea("a", b"1")]).unwrap();
        for (bad, why) in [
            (ea("x*", b"1"), EaError::BadName),
            (ea("", b"1"), EaError::EmptyName),
            (ea("dosattrib", b"1"), EaError::Protected),
            (ea("dosstream.x", b"1"), EaError::Protected),
            (ea("big", &[0; 4041]), EaError::TooLarge),
        ] {
            assert_eq!(l.apply(&p, &[ea("b", b"2"), bad]), Err(why));
            assert_eq!(l.entries.len(), 1);
        }
    }

    #[test]
    fn the_limit_is_counted_with_the_overheads() {
        let p = persona();
        let mut l = EaList::default();
        assert!(l.apply(&p, &[ea("big", &[7; 4040])]).is_ok());
        let mut l = EaList::default();
        assert_eq!(
            l.apply(&p, &[ea("big", &[7; 4041])]),
            Err(EaError::TooLarge)
        );
    }

    #[test]
    fn the_encoded_list_parses_back() {
        let p = persona();
        let mut l = EaList::default();
        l.apply(&p, &[ea("Alpha", b"1234"), ea("Beta", b"xy")])
            .unwrap();
        let wire = l.encode();
        assert_eq!(wire.len() as u32, l.size());
        assert_eq!(parse(&wire).unwrap(), l.entries);
    }

    proptest! {
        #[test]
        fn parsing_never_panics(data in proptest::collection::vec(any::<u8>(), 0..300)) {
            let _ = parse(&data);
        }

        #[test]
        fn what_parses_can_be_applied(data in proptest::collection::vec(any::<u8>(), 0..300)) {
            if let Ok(list) = parse(&data) {
                let mut l = EaList::default();
                if l.apply(&persona(), &list).is_ok() {
                    prop_assert!(parse(&l.encode()).is_ok() || l.is_empty());
                }
            }
        }
    }
}
