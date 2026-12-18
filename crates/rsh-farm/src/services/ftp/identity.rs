//! Unix identities of FTP principals, for engine personas with `unix_permissions`.
//!
//! A real server asks its system who a user is: uid and primary gid from `/etc/passwd`,
//! supplementary groups from `/etc/group`. The decoy answers from the same place, the
//! `/etc/passwd` and `/etc/group` of its own file system (the base tree, never an actor's
//! overlay: an upload cannot change who a user is), unless the service descriptor lists the
//! identities itself. Both files are parsed with bounds; malformed lines are skipped.

use std::collections::BTreeMap;

use rsh_proto_ftp::{FsSeed, UnixIdentity};

/// Longest `/etc/passwd` or `/etc/group` read.
pub const MAX_FILE_BYTES: usize = 1 << 20;
/// Most users or groups kept.
pub const MAX_ENTRIES: usize = 4096;
/// Most supplementary groups of one user.
pub const MAX_GROUPS: usize = 64;

/// Identities from the text of `/etc/passwd` and `/etc/group`.
pub fn from_files(passwd: &str, group: &str) -> BTreeMap<String, UnixIdentity> {
    let mut users: BTreeMap<String, UnixIdentity> = BTreeMap::new();
    for line in bounded(passwd).lines().take(MAX_ENTRIES) {
        let f: Vec<&str> = line.split(':').collect();
        let (Some(name), Some(uid), Some(gid)) = (f.first(), f.get(2), f.get(3)) else {
            continue;
        };
        let (Ok(uid), Ok(gid)) = (uid.trim().parse::<u32>(), gid.trim().parse::<u32>()) else {
            continue;
        };
        if name.is_empty() || name.starts_with('#') {
            continue;
        }
        users.entry((*name).to_owned()).or_insert(UnixIdentity {
            uid,
            gid,
            groups: Vec::new(),
        });
    }
    for line in bounded(group).lines().take(MAX_ENTRIES) {
        let f: Vec<&str> = line.split(':').collect();
        let (Some(gid), Some(members)) = (f.get(2), f.get(3)) else {
            continue;
        };
        let Ok(gid) = gid.trim().parse::<u32>() else {
            continue;
        };
        for m in members.split(',').map(str::trim).filter(|m| !m.is_empty()) {
            if let Some(u) = users.get_mut(m)
                && u.gid != gid
                && !u.groups.contains(&gid)
                && u.groups.len() < MAX_GROUPS
            {
                u.groups.push(gid);
            }
        }
    }
    users
}

fn bounded(text: &str) -> &str {
    if text.len() <= MAX_FILE_BYTES {
        return text;
    }
    let mut end = MAX_FILE_BYTES;
    while !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    text.get(..end).unwrap_or_default()
}

fn seed_text(seed: &FsSeed, path: &str) -> Option<String> {
    let e = seed.entries.iter().find(|e| e.path == path)?;
    if let Some(t) = &e.content {
        return Some(t.clone());
    }
    let h = e.content_hex.as_ref()?;
    let bytes = hex::decode(h.get(..h.len().min(MAX_FILE_BYTES * 2))?).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Identities from a seed's `/etc/passwd` and `/etc/group`; `None` without a passwd file.
pub fn from_seed(seed: &FsSeed) -> Option<BTreeMap<String, UnixIdentity>> {
    let passwd = seed_text(seed, "/etc/passwd")?;
    let group = seed_text(seed, "/etc/group").unwrap_or_default();
    Some(from_files(&passwd, &group))
}

fn manifest_text(manifest: &rsh_vfs::Manifest, path: &str) -> Option<String> {
    use base64::Engine as _;
    let e = manifest
        .entries
        .iter()
        .find(|e| e.path.trim_end_matches('/') == path)?;
    match e.content.as_ref()? {
        rsh_vfs::ContentSpec::Inline(t) => Some(t.clone()),
        rsh_vfs::ContentSpec::InlineBase64(b) => base64::engine::general_purpose::STANDARD
            .decode(b.get(..b.len().min(MAX_FILE_BYTES * 2))?)
            .ok()
            .map(|v| String::from_utf8_lossy(&v).into_owned()),
        _ => None,
    }
}

/// Identities from a manifest's inline `/etc/passwd` and `/etc/group`; `None` without one.
pub fn from_manifest(manifest: &rsh_vfs::Manifest) -> Option<BTreeMap<String, UnixIdentity>> {
    let passwd = manifest_text(manifest, "/etc/passwd")?;
    let group = manifest_text(manifest, "/etc/group").unwrap_or_default();
    Some(from_files(&passwd, &group))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwd_and_group_give_ids_and_supplementary_groups() {
        let ids = from_files(
            "root:x:0:0:root:/root:/bin/bash\njsmith:x:1000:1000:J:/home/jsmith:/bin/bash\n\
             broken\nbad:x:nan:1::/:\nupload:x:1001:1001::/home/upload:/bin/sh\n",
            "root:x:0:\nadm:x:4:jsmith, upload\njsmith:x:1000:jsmith\nweird:x:zz:jsmith\n",
        );
        assert_eq!(ids.len(), 3);
        let j = ids.get("jsmith").cloned().unwrap_or_default();
        assert_eq!(
            (j.uid, j.gid, j.groups.as_slice()),
            (1000, 1000, &[4u32][..])
        );
        assert_eq!(ids.get("upload").map(|u| u.groups.clone()), Some(vec![4]));
        assert!(!ids.contains_key("bad"));
    }

    proptest::proptest! {
        #[test]
        fn arbitrary_text_never_panics(a in ".{0,400}", b in ".{0,400}") {
            let _ = from_files(&a, &b);
        }
    }
}
