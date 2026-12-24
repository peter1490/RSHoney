//! What the server keeps about files beside what their filesystem holds: extended attributes
//! and security descriptors a client set. It is shared by the connections that share a
//! [`crate::CachingScope`], is bounded, and goes with the file.

use std::collections::HashMap;

use parking_lot::Mutex;

use crate::ea::EaList;
use crate::secdesc::PosixAcl;

/// What is kept for one file.
#[derive(Clone, Debug, Default)]
pub(crate) struct Kept {
    pub(crate) eas: EaList,
    pub(crate) acl: Option<PosixAcl>,
    /// The data of a reparse point, as it was set.
    pub(crate) reparse: Option<Vec<u8>>,
}

/// The kept state of files, named by share and `IndexNumber`, so that it follows a file
/// through renames and is one for all its names.
#[derive(Debug, Default)]
pub(crate) struct KeptFiles(Mutex<HashMap<(String, u64), Kept>>);

/// There is no room for another file.
#[derive(Debug)]
pub(crate) struct Full;

impl KeptFiles {
    fn key(share: &str, file_id: u64) -> (String, u64) {
        (share.to_uppercase(), file_id)
    }

    /// What is kept for the file, if anything.
    pub(crate) fn get(&self, share: &str, file_id: u64) -> Option<Kept> {
        self.0.lock().get(&Self::key(share, file_id)).cloned()
    }

    /// Changes what is kept for the file with `change`; nothing is kept when it fails or when
    /// there is no room (`max` files) for one more.
    pub(crate) fn update<E>(
        &self,
        share: &str,
        file_id: u64,
        max: u32,
        change: impl FnOnce(&mut Kept) -> Result<(), E>,
    ) -> Result<Result<(), E>, Full> {
        let key = Self::key(share, file_id);
        let mut map = self.0.lock();
        let mut kept = map.get(&key).cloned().unwrap_or_default();
        if let Err(e) = change(&mut kept) {
            return Ok(Err(e));
        }
        if !map.contains_key(&key) && map.len() >= max as usize {
            return Err(Full);
        }
        map.insert(key, kept);
        Ok(Ok(()))
    }

    /// The file is gone.
    pub(crate) fn forget(&self, share: &str, file_id: u64) {
        self.0.lock().remove(&Self::key(share, file_id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_number_of_files_is_bounded() {
        let k = KeptFiles::default();
        let set = |id| k.update("a", id, 1, |_| Ok::<(), ()>(()));
        assert!(matches!(set(1), Ok(Ok(()))));
        assert!(matches!(set(1), Ok(Ok(()))));
        assert!(matches!(set(2), Err(Full)));
        k.forget("A", 1);
        assert!(matches!(set(2), Ok(Ok(()))));
    }
}
