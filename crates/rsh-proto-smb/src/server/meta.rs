//! What a server with POSIX permissions keeps about a file beside its content: hard links,
//! extended attributes and the security descriptor a client sets, and the access they give.

use std::sync::Arc;

use super::Conn;
use super::file::access;
use crate::ea::{self, EaError};
use crate::events::SessionKind;
use crate::fs::{
    ATTR_HIDDEN, ATTR_NORMAL, ATTR_READONLY, FileMeta, FsError, OpenId, SmbFilesystem, SmbPath,
};
use crate::kept::Kept;
use crate::secdesc::{self, Change, Descriptor, PosixAcl, StoreError, Token};
use crate::smb2::info::secinfo;
use crate::wire::from_utf16le;

/// `FILE_READ_EA` and `FILE_WRITE_EA`.
const READ_EA: u32 = 0x0000_0008;
const WRITE_EA: u32 = 0x0000_0010;
/// `FILE_DELETE_CHILD`.
const DELETE_CHILD: u32 = 0x0000_0040;
/// `READ_CONTROL`, `WRITE_DAC`, `WRITE_OWNER` and `SYNCHRONIZE`.
const READ_CONTROL: u32 = 0x0002_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const WRITE_OWNER: u32 = 0x0008_0000;
const SYNCHRONIZE: u32 = 0x0010_0000;
/// `SE_DACL_PRESENT`.
const DACL_PRESENT: u16 = 0x0004;

/// Entries of a set descriptor's list that are kept.
const MAX_KEPT_ENTRIES: usize = 256;

/// What a session may do with one object.
#[derive(Clone, Copy, Debug)]
pub(super) struct Rights {
    /// What the descriptor's entries, and owning the object, allow.
    pub(super) entries: u32,
    /// The maximal access of the object: with what the directory it is in gives, less what
    /// the share and the read-only attribute take.
    pub(super) maximal: u32,
    /// Whether the directory gives the right to delete the object.
    pub(super) parent_deletes: bool,
    /// Whether the object's permissions let its data be written: an entry of the list may
    /// allow what they do not (a directory's are not looked at).
    pub(super) writable: bool,
}

impl Rights {
    /// Whether an open asking for `wanted` (without `MAXIMUM_ALLOWED`) is allowed.
    pub(super) fn allows(&self, wanted: u32) -> bool {
        let mut have = self.entries | access::FILE_READ_ATTRIBUTES | SYNCHRONIZE;
        if self.parent_deletes {
            have |= access::DELETE;
        }
        wanted & !have == 0
    }
}

/// The metadata of a file with what is kept for it.
pub(super) fn with_eas(allocation: u64, kept: &Kept, meta: &mut FileMeta) {
    meta.ea_size = kept.eas.size();
    if !meta.is_directory && !kept.eas.is_empty() {
        meta.allocation_size = meta.allocation_size.max(allocation);
    }
}

/// Whether the list of `new` is one that leaves what the object has.
fn keeps_list(rules: &crate::persona::SecurityPersona, new: &Descriptor) -> bool {
    rules.empty_dacl_keeps && new.dacl.as_ref().is_some_and(Vec::is_empty)
}

/// Gives `meta` the hidden attribute.
pub(super) fn hide(meta: &mut FileMeta) {
    meta.attributes = (meta.attributes & !ATTR_NORMAL) | ATTR_HIDDEN;
}

/// The object of an open: what is needed to keep and to ask about it.
pub(super) struct Object<'a> {
    pub(super) fs: &'a Arc<dyn SmbFilesystem>,
    pub(super) open: OpenId,
    pub(super) path: &'a SmbPath,
    pub(super) share: &'a str,
    pub(super) share_index: usize,
}

impl Conn {
    /// The identities the session of an open acts with; `None` when the persona does not
    /// decide access from descriptors for it.
    pub(super) fn token(&self, session_id: u64) -> Option<Token> {
        let security = self.persona.files.security.as_ref()?;
        let session = self.sessions.get(&session_id)?;
        match session.kind {
            SessionKind::Authenticated => {
                let name = session
                    .principal
                    .username
                    .as_deref()
                    .or(session.principal.principal.as_deref())?;
                let name = name.rsplit('\\').next().unwrap_or(name);
                let token = secdesc::token(security, Some(name));
                token.user.is_some().then_some(token)
            }
            SessionKind::Guest | SessionKind::Anonymous => Some(secdesc::token(security, None)),
        }
    }

    /// The descriptor of an object when no client has set one: the filesystem's, or the
    /// share's default.
    pub(super) fn default_descriptor(
        &self,
        share: &str,
        share_index: usize,
        path: &SmbPath,
        meta: &FileMeta,
    ) -> Vec<u8> {
        meta.security_descriptor.clone().unwrap_or_else(|| {
            // The root of a home says whose it is; the share is named after the account.
            if path.is_root()
                && share_index == self.persona.shares.len()
                && let Some(h) = &self.persona.homes
                && !h.root_security_descriptor.0.is_empty()
            {
                return self.home_root_descriptor(h, Some(share)).0;
            }
            self.share_at(share_index)
                .map(|s| s.descriptor_for(path.is_root(), meta.is_directory).to_vec())
                .unwrap_or_default()
        })
    }

    /// The descriptor of an object: the one a client set, else the default one.
    pub(super) fn descriptor_of(
        &self,
        share: &str,
        share_index: usize,
        path: &SmbPath,
        meta: &FileMeta,
    ) -> Vec<u8> {
        match self.kept.get(share, meta.file_id).and_then(|k| k.acl) {
            Some(acl) => acl.descriptor(meta.is_directory),
            None => self.default_descriptor(share, share_index, path, meta),
        }
    }

    /// What the object's descriptor allows `token`, owning it included.
    fn entry_rights(
        &self,
        token: &Token,
        share: &str,
        share_index: usize,
        path: &SmbPath,
        meta: &FileMeta,
    ) -> Option<(u32, bool)> {
        let (mut rights, owner, write) =
            match self.kept.get(share, meta.file_id).and_then(|k| k.acl) {
                Some(acl) => (
                    acl.rights(token, meta.is_directory),
                    token.user.as_ref() == Some(&acl.owner),
                    acl.may_write(token),
                ),
                None => {
                    let d =
                        secdesc::parse(&self.default_descriptor(share, share_index, path, meta))
                            .ok()?;
                    d.dacl.as_ref()?;
                    let allowed = secdesc::allowed(&d, token);
                    (allowed, secdesc::owns(&d, token), true)
                }
            };
        if owner {
            rights |= WRITE_DAC | READ_CONTROL;
        }
        Some((rights, write))
    }

    /// What the session may do with the object `meta` at `path`.
    pub(super) async fn rights(
        &mut self,
        session_id: u64,
        object: &Object<'_>,
        meta: &FileMeta,
    ) -> Option<Rights> {
        let security = self.persona.files.security.clone()?;
        let token = self.token(session_id)?;
        let (entries, write) =
            self.entry_rights(&token, object.share, object.share_index, object.path, meta)?;
        let parent_deletes = if object.path.is_root() {
            false
        } else {
            let parent = object.path.parent();
            match object.fs.stat(&parent).await {
                Ok(m) => self
                    .entry_rights(&token, object.share, object.share_index, &parent, &m)
                    .is_some_and(|(r, _)| r & DELETE_CHILD != 0),
                Err(_) => false,
            }
        };
        let mut maximal = entries;
        if parent_deletes {
            maximal |= access::DELETE;
        }
        if !self.share_writable(object.share_index, object.fs) {
            maximal &= !security.read_only_share_strips;
        }
        if meta.attributes & ATTR_READONLY != 0 {
            maximal &= !security.read_only_attribute_strips;
        }
        Some(Rights {
            entries,
            maximal,
            parent_deletes,
            writable: write || meta.is_directory,
        })
    }

    /// `FileFullEaInformation` set on an open.
    pub(super) async fn set_eas(
        &mut self,
        object: &Object<'_>,
        granted: u32,
        writable: bool,
        data: &[u8],
    ) -> u32 {
        let st = self.persona.status;
        let Some(rules) = self.persona.files.extended_attributes.clone() else {
            return st.write_refused;
        };
        if granted & WRITE_EA == 0 {
            return st.access_denied;
        }
        if !writable {
            return st.write_refused;
        }
        let list = match ea::parse(data) {
            Ok(list) => list,
            Err(e) => return self.ea_status(&rules, e),
        };
        let meta = match object.fs.stat_open(object.open, object.path).await {
            Ok(m) => m,
            Err(e) => return self.fs_status(&e),
        };
        let had = self.kept.get(object.share, meta.file_id).map(|k| k.eas);
        // Removing what is not there changes nothing; everything else counts as a change,
        // a value set again included.
        let changes = list
            .iter()
            .any(|c| !c.value.is_empty() || had.as_ref().is_some_and(|h| h.has(&c.name)));
        let status = self.keep_eas(&rules, object.share, meta.file_id, &list);
        if status == super::nt::SUCCESS && changes {
            self.report(object.share, object.path, None, |r| &r.ea_changed);
        }
        status
    }

    /// Applies a parsed list to what is kept for the file.
    pub(super) fn keep_eas(
        &mut self,
        rules: &crate::persona::EaPersona,
        share: &str,
        file_id: u64,
        list: &[ea::Ea],
    ) -> u32 {
        let max = self.persona.limits.max_kept_files;
        match self
            .kept
            .update(share, file_id, max, |k| k.eas.apply(rules, list))
        {
            Ok(Ok(())) => super::nt::SUCCESS,
            Ok(Err(e)) => self.ea_status(rules, e),
            Err(_) => self.persona.status.insufficient_resources,
        }
    }

    pub(super) fn ea_status(&self, rules: &crate::persona::EaPersona, e: EaError) -> u32 {
        let st = self.persona.status;
        match e {
            EaError::Malformed | EaError::EmptyName => st.invalid_parameter,
            EaError::BadName => rules.bad_name_status,
            EaError::Protected => st.access_denied,
            EaError::TooLarge => rules.list_too_large_status,
        }
    }

    /// The answer to `FileFullEaInformation` asked of an open.
    pub(super) fn full_eas(
        &self,
        share: &str,
        meta: &FileMeta,
        granted: u32,
    ) -> Result<Vec<u8>, u32> {
        let st = self.persona.status;
        let Some(rules) = &self.persona.files.extended_attributes else {
            return Err(st.not_supported);
        };
        if granted & READ_EA == 0 {
            return Err(st.access_denied);
        }
        self.kept
            .get(share, meta.file_id)
            .filter(|k| !k.eas.is_empty())
            .map(|k| k.eas.encode())
            .ok_or(rules.none_status)
    }

    /// Adds the hidden attribute a name that begins with `.` has, where the persona says so.
    pub(super) fn dot_hidden(&self, meta: &mut FileMeta) {
        if self
            .persona
            .files
            .create
            .is_some_and(|r| r.dot_files_hidden)
            && meta.name.starts_with('.')
        {
            hide(meta);
        }
    }

    /// Puts the size of what is kept for the file into its metadata.
    pub(super) fn with_kept(&self, share: &str, meta: &mut FileMeta) {
        if let Some(rules) = &self.persona.files.extended_attributes
            && let Some(kept) = self.kept.get(share, meta.file_id)
        {
            with_eas(rules.allocation_bytes, &kept, meta);
        }
    }

    /// The attributes a `CREATE` that makes a file asks for, checked before it is made.
    pub(super) fn new_eas(
        &self,
        contexts: &[(Vec<u8>, Vec<u8>)],
        creating: bool,
    ) -> Result<Option<Vec<ea::Ea>>, u32> {
        let Some(rules) = &self.persona.files.extended_attributes else {
            return Ok(None);
        };
        let Some((_, data)) = contexts.iter().find(|(n, _)| n.as_slice() == b"ExtA") else {
            return Ok(None);
        };
        if !creating {
            return Ok(None);
        }
        let list = ea::parse(data).map_err(|e| self.ea_status(rules, e))?;
        ea::EaList::default()
            .apply(rules, &list)
            .map_err(|e| self.ea_status(rules, e))?;
        Ok(Some(list))
    }

    /// The descriptor the `SecD` context of a `CREATE` asks a new file to have, read before
    /// anything is made.
    pub(super) fn new_descriptor(
        &self,
        contexts: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<Option<Descriptor>, u32> {
        let Some(status) = self
            .persona
            .files
            .security
            .as_ref()
            .and_then(|s| s.create_descriptor_invalid_status)
        else {
            return Ok(None);
        };
        let Some((_, data)) = contexts.iter().find(|(n, _)| n.as_slice() == b"SecD") else {
            return Ok(None);
        };
        secdesc::parse(data).map(Some).map_err(|_| status)
    }

    /// Gives the new object the access list of `new`; without a list it keeps the default.
    pub(super) fn apply_new_descriptor(
        &mut self,
        object: &Object<'_>,
        meta: &FileMeta,
        new: &Descriptor,
    ) -> u32 {
        let st = self.persona.status;
        let Some(rules) = self.persona.files.security.clone() else {
            return super::nt::SUCCESS;
        };
        if new.control & DACL_PRESENT == 0 || new.dacl.is_none() || keeps_list(&rules, new) {
            return super::nt::SUCCESS;
        }
        let default = self.default_descriptor(object.share, object.share_index, object.path, meta);
        let Some(mut acl) = secdesc::parse(&default).ok().and_then(|d| PosixAcl::of(&d)) else {
            return super::nt::SUCCESS;
        };
        if let Err(StoreError::TooMany) = acl.set(
            &rules,
            new.dacl.as_deref(),
            meta.is_directory,
            MAX_KEPT_ENTRIES,
        ) {
            return st.insufficient_resources;
        }
        let max = self.persona.limits.max_kept_files;
        match self
            .kept
            .update::<()>(object.share, meta.file_id, max, |k| {
                k.acl = Some(acl);
                Ok(())
            }) {
            Ok(_) => super::nt::SUCCESS,
            Err(_) => st.insufficient_resources,
        }
    }

    /// `SET_INFO` of a security descriptor (`addl`: the parts the client named).
    pub(super) async fn set_security(
        &mut self,
        session_id: u64,
        object: &Object<'_>,
        granted: u32,
        writable: bool,
        addl: u32,
        data: &[u8],
    ) -> u32 {
        let st = self.persona.status;
        let Some(rules) = self.persona.files.security.clone() else {
            return st.access_denied;
        };
        let new = match secdesc::parse(data) {
            Ok(d) => d,
            Err(secdesc::ParseError::Short) => return rules.malformed_descriptor_status,
            Err(secdesc::ParseError::Invalid) => return st.invalid_parameter,
        };
        if addl & secinfo::SACL != 0
            || (addl & (secinfo::OWNER | secinfo::GROUP) != 0 && granted & WRITE_OWNER == 0)
            || (addl & secinfo::DACL != 0 && granted & WRITE_DAC == 0)
        {
            return st.access_denied;
        }
        if !writable {
            return st.write_refused;
        }
        let meta = match object.fs.stat_open(object.open, object.path).await {
            Ok(m) => m,
            Err(e) => return self.fs_status(&e),
        };
        let kept = self
            .kept
            .get(object.share, meta.file_id)
            .and_then(|k| k.acl);
        let current: Option<Descriptor> = secdesc::parse(&self.descriptor_of(
            object.share,
            object.share_index,
            object.path,
            &meta,
        ))
        .ok();
        let Some(current) = current else {
            return st.access_denied;
        };
        let token = self.token(session_id).unwrap_or(Token {
            user: None,
            groups: Vec::new(),
        });
        for (part, named, is_owner) in [
            (secinfo::OWNER, &new.owner, true),
            (secinfo::GROUP, &new.group, false),
        ] {
            let (Some(new), true) = (named, addl & part != 0) else {
                continue;
            };
            let change = if is_owner {
                current
                    .owner
                    .as_ref()
                    .map(|c| secdesc::owner_change(&rules, c, new))
            } else {
                current
                    .group
                    .as_ref()
                    .map(|c| secdesc::group_change(&rules, c, &token, new))
            };
            match change {
                Some(Change::Same) => {}
                Some(Change::Denied) | None => return st.access_denied,
                Some(Change::Invalid) => return rules.invalid_owner_status,
            }
        }
        if addl & secinfo::DACL == 0 || new.control & DACL_PRESENT == 0 {
            return super::nt::SUCCESS;
        }
        // Nothing is stored, so the object goes on showing the list it has.
        if keeps_list(&rules, &new) {
            self.report(object.share, object.path, None, |r| &r.security_changed);
            return super::nt::SUCCESS;
        }
        let Some(mut acl) = kept.or_else(|| PosixAcl::of(&current)) else {
            return st.access_denied;
        };
        if let Err(StoreError::TooMany) = acl.set(
            &rules,
            new.dacl.as_deref(),
            meta.is_directory,
            MAX_KEPT_ENTRIES,
        ) {
            return st.insufficient_resources;
        }
        let max = self.persona.limits.max_kept_files;
        match self
            .kept
            .update::<()>(object.share, meta.file_id, max, |k| {
                k.acl = Some(acl);
                Ok(())
            }) {
            Ok(_) => {
                self.report(object.share, object.path, None, |r| &r.security_changed);
                super::nt::SUCCESS
            }
            Err(_) => st.insufficient_resources,
        }
    }

    /// The number of names of the object, as `FileStandardInformation` gives it.
    pub(super) async fn link_count(
        &mut self,
        fs: &Arc<dyn SmbFilesystem>,
        path: &SmbPath,
        directory: bool,
        pending: bool,
    ) -> u32 {
        if directory {
            let none = pending
                && self
                    .persona
                    .files
                    .set_info
                    .as_ref()
                    .is_some_and(|r| r.pending_directory_has_no_links);
            return u32::from(!none);
        }
        if !fs.has_hard_links() {
            return 1;
        }
        let n = fs.link_count(path).await.unwrap_or(1);
        n.saturating_sub(u32::from(pending))
    }

    /// The new name of a `FileLinkInformation` buffer and whether it may replace a file.
    pub(super) fn parse_link(data: &[u8]) -> Option<(bool, String)> {
        let mut r = crate::wire::Reader::new(data);
        let replace = r.u8()? != 0;
        r.skip(7)?;
        let _root = r.u64()?;
        let len = r.u32()? as usize;
        Some((replace, from_utf16le(r.take(len)?)))
    }

    /// The status of a failure to link.
    pub(super) fn link_status(&self, e: &FsError) -> u32 {
        match e {
            FsError::NotFound => self.persona.status.object_path_not_found,
            other => self.fs_status(other),
        }
    }
}
