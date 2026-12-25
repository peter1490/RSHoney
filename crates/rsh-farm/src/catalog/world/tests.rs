//! What the merges of this module have in common: what a descriptor writes itself wins.

use std::sync::Arc;

use rsh_proto_kerberos::principal::DirectoryDescriptor as Principals;
use rsh_proto_ldap::store::DirectoryDescriptor as Directory;
use rsh_vfs::{ContentSpec, Manifest};
use rsh_world::World;
use rsh_world::model::{HostId, TreeKind};

use super::{Collection, DecoyWorld, directory, files, mail, principals};

/// A small world with its honeytokens minted.
pub(super) fn world() -> World {
    let spec = rsh_world::WorldSpec::new(
        "acme",
        "retail",
        "gb",
        8,
        rsh_core::Timestamp::from_unix_seconds(1_795_253_400).expect("time"),
    );
    let catalog = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../rsh-world/tests/fixtures/illustrative-catalog.yaml");
    let catalog = std::fs::read_to_string(catalog).expect("catalogue");
    let catalog = rsh_world::Catalog::from_yaml_str(&catalog).expect("catalogue");
    let packs = rsh_world::Packs::builtin().expect("packs");
    let mut world = rsh_world::generate(7, &spec, &packs, &catalog).expect("world");
    let mut minter = rsh_world::DeterministicMinter::new(b"unit");
    rsh_world::fill_tokens(&mut world, &mut minter).expect("tokens");
    world
}

/// The host that serves the first share of `world`.
pub(super) fn share_host(world: &World) -> HostId {
    world
        .content
        .file_trees
        .iter()
        .find(|t| t.kind == TreeKind::Share)
        .map(|t| t.host.clone())
        .expect("a share")
}

/// A directory as the LDAP service reads one.
fn directory_of(text: &str) -> Directory {
    serde_yaml_ng::with::singleton_map_recursive::deserialize(
        serde_yaml_ng::Deserializer::from_str(text),
    )
    .expect("descriptor")
}

fn view() -> DecoyWorld {
    let world = world();
    let persona = rsh_world::derive_persona(&world, &share_host(&world)).expect("persona");
    DecoyWorld::new(Arc::new(world), Arc::new(persona))
}

/// The base DN of the world's directory.
fn base_dn(view: &DecoyWorld) -> String {
    view.world()
        .domains
        .forest
        .split('.')
        .map(|l| format!("DC={l}"))
        .collect::<Vec<_>>()
        .join(",")
}

#[test]
fn a_manifests_own_file_is_not_replaced_by_the_worlds() {
    let view = view();
    let bare = "rules: { flavor: unix, case_sensitive: true, dotdot: physical, \
         max_component_len: 255, max_path_len: 4096, max_depth: 64, max_symlink_hops: 8, \
         dir_link_count: subdirs_plus_two, block_size: 4096 }\n\
         defaults: { file_mode: \"0644\", dir_mode: \"0755\", symlink_mode: \"0777\", uid: 0, \
         gid: 0, owner: root, group: root, mtime: \"2026-01-01T00:00:00Z\", dir_size: 4096, \
         first_inode: 2 }\n";
    let spec: files::WorldFiles = serde_yaml_ng::from_str(
        "{ roots: [file_trees], share: \"/srv/{name}\", home: \"/home/{account}\" }",
    )
    .expect("spec");
    let merge = |manifest: &mut Manifest| {
        files::merge(&view, &spec, &[Collection::FileTrees], manifest, None).expect("merge")
    };
    let mut manifest = Manifest::from_yaml(&format!("{bare}entries: []\n")).expect("manifest");
    merge(&mut manifest);
    let path = manifest
        .entries
        .iter()
        .find(|e| matches!(e.content, Some(ContentSpec::Inline(_))))
        .map(|e| e.path.clone())
        .expect("a world file with text");

    let own = format!(
        "{bare}entries:\n  - {{ path: {path:?}, type: file, content: {{ inline: own }} }}\n"
    );
    let mut manifest = Manifest::from_yaml(&own).expect("manifest");
    merge(&mut manifest);
    let at: Vec<_> = manifest.entries.iter().filter(|e| e.path == path).collect();
    assert_eq!(at.len(), 1, "{path}");
    assert!(
        matches!(&at[0].content, Some(ContentSpec::Inline(t)) if t == "own"),
        "{:?}",
        at[0].content
    );
}

#[test]
fn a_directorys_own_entry_is_not_replaced_by_the_worlds() {
    let view = view();
    let text = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/svc-world/illustrative-world-directory.yaml"
    ))
    .replace("{{base_dn}}", &base_dn(&view));
    let spec: directory::WorldDirectory = serde_yaml_ng::from_str(
        "roots: [directory]\n\
         time: filetime\n\
         attributes:\n\
         \x20 - { from: account, to: uid }\n\
         \x20 - { from: description, to: description }\n\
         classes:\n\
         \x20 domain: [top, domain]\n\
         \x20 organizational_unit: [top, organizationalUnit]\n\
         \x20 group: [top, group]\n\
         \x20 user: [top, person]\n\
         \x20 computer: [top, computer]\n\
         \x20 service_account: [top, serviceAccount]\n",
    )
    .expect("spec");

    let mut descriptor = directory_of(&text);
    directory::merge(&view, &spec, &mut descriptor).expect("merge");
    let dn = descriptor
        .entries
        .iter()
        .find(|e| e.attributes.contains_key("uid"))
        .map(|e| e.dn.clone())
        .expect("a world account");

    let own = text.replace(
        "entries: []",
        &format!(
            "entries:\n  - {{ dn: {dn:?}, attributes: {{ objectClass: [top, person], \
             description: written-by-the-descriptor }} }}"
        ),
    );
    let mut descriptor = directory_of(&own);
    directory::merge(&view, &spec, &mut descriptor).expect("merge");
    let at: Vec<_> = descriptor
        .entries
        .iter()
        .filter(|e| e.dn.eq_ignore_ascii_case(&dn))
        .collect();
    assert_eq!(at.len(), 1, "{dn}");
    assert!(!at[0].attributes.contains_key("uid"), "{:?}", at[0]);
    assert!(
        format!("{:?}", at[0]).contains("written-by-the-descriptor"),
        "{:?}",
        at[0]
    );
}

#[test]
fn a_declared_principal_is_not_replaced_by_the_worlds() {
    let view = view();
    let text = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/svc-world/illustrative-world-principals.yaml"
    ))
    .replace("{{realm}}", "ACME.EXAMPLE");
    let spec: principals::WorldPrincipals = serde_yaml_ng::from_str(
        "{ roots: [principals], users: { name_type: 1, preauth_required: true, etypes: [18], \
         kvno: 3 } }",
    )
    .expect("spec");

    let mut descriptor: Principals = serde_yaml_ng::from_str(&text).expect("descriptor");
    let declared = descriptor.principals.len();
    principals::merge(&view, &spec, &mut descriptor).expect("merge");
    let added = descriptor.principals.get(declared).expect("a world user");
    assert_eq!(added.kvno, 3);
    let name = added.name.clone();

    let own = format!(
        "{}\n  - {{ name: {name:?}, name_type: 1, kind: user, state: disabled, \
         preauth_required: false, etypes: [18], kvno: 42 }}\n",
        text.trim_end()
    );
    let mut descriptor: Principals = serde_yaml_ng::from_str(&own).expect("descriptor");
    principals::merge(&view, &spec, &mut descriptor).expect("merge");
    let at: Vec<_> = descriptor
        .principals
        .iter()
        .filter(|p| p.name.join("/").eq_ignore_ascii_case(&name.join("/")))
        .collect();
    assert_eq!(at.len(), 1, "{name:?}");
    assert_eq!(at[0].kvno, 42);
}

#[test]
fn what_a_world_adds_to_a_filesystem_is_bounded() {
    let view = view();
    let merge = |limits: &str| {
        let spec: files::WorldFiles = serde_yaml_ng::from_str(&format!(
            "{{ roots: [file_trees], share: \"/srv/{{name}}\", home: \"/home/{{account}}\"{limits} }}"
        ))
        .expect("spec");
        let mut manifest = Manifest::from_yaml(
            "rules: { flavor: unix, case_sensitive: true, dotdot: physical, \
             max_component_len: 255, max_path_len: 4096, max_depth: 64, max_symlink_hops: 8, \
             dir_link_count: subdirs_plus_two, block_size: 4096 }\n\
             defaults: { file_mode: \"0644\", dir_mode: \"0755\", symlink_mode: \"0777\", uid: 0, \
             gid: 0, owner: root, group: root, mtime: \"2026-01-01T00:00:00Z\", dir_size: 4096, \
             first_inode: 2 }\nentries: []\n",
        )
        .expect("manifest");
        files::merge(&view, &spec, &[Collection::FileTrees], &mut manifest, None).map(|_| manifest)
    };

    let why = merge(", max_entries: 1").expect_err("too many entries");
    assert!(why.contains("more than 1 entries"), "{why}");
    let why = merge(", max_total_bytes: 1").expect_err("too many bytes");
    assert!(why.contains("more than 1 bytes"), "{why}");

    let manifest = merge(", max_file_bytes: 10").expect("cut files");
    let sizes: Vec<u64> = manifest
        .entries
        .iter()
        .filter_map(|e| match &e.content {
            Some(ContentSpec::Inline(text)) => Some(text.len() as u64),
            Some(ContentSpec::Blob { size, .. }) => Some(*size),
            _ => None,
        })
        .collect();
    assert!(!sizes.is_empty());
    assert!(sizes.iter().all(|s| *s <= 10), "{sizes:?}");
}

/// An account of the world never takes a number the manifest's own account files give
/// somebody else: `ls -l` would show one for the other.
#[test]
fn account_numbers_the_manifest_uses_are_refused() {
    let view = view();
    let merge = |base: u32, gid: &str| {
        let spec: files::WorldFiles = serde_yaml_ng::from_str(&format!(
            "{{ roots: [file_trees], home: \"/home/{{account}}\", share: \"/srv/{{name}}\", \
             accounts: {{ uid_base: {base}, shell: /bin/sh{gid} }} }}"
        ))
        .expect("spec");
        let mut manifest = Manifest::from_yaml(
            "rules: { flavor: unix, case_sensitive: true, dotdot: physical, \
             max_component_len: 255, max_path_len: 4096, max_depth: 64, max_symlink_hops: 8, \
             dir_link_count: subdirs_plus_two, block_size: 4096 }\n\
             defaults: { file_mode: \"0644\", dir_mode: \"0755\", symlink_mode: \"0777\", uid: 0, \
             gid: 0, owner: root, group: root, mtime: \"2026-01-01T00:00:00Z\", dir_size: 4096, \
             first_inode: 2 }\n\
             entries:\n\
             \x20 - { path: /etc/passwd, type: file, content: { inline: \"pi:x:1000:1000::/home/pi:/bin/sh\\n\" } }\n\
             \x20 - { path: /etc/group, type: file, content: { inline: \"staff:x:3001:\\n\" } }\n",
        )
        .expect("manifest");
        files::merge(&view, &spec, &[Collection::FileTrees], &mut manifest, None).map(|_| ())
    };
    let why = merge(1000, "").expect_err("the uid of pi");
    assert!(why.contains("uid 1000") && why.contains("pi"), "{why}");
    let why = merge(3000, "").expect_err("the gid of staff");
    assert!(why.contains("gid 3001") && why.contains("staff"), "{why}");
    // Accounts that share a primary group take no group number of their own.
    merge(3000, ", gid: 100").expect("a shared group");
    merge(2000, "").expect("numbers above the manifest's");
}

#[test]
fn an_attached_file_whose_token_has_no_value_is_not_served() {
    use rsh_world::model::{Attachment, DocumentRef, FolderKind};

    let mut world = world();
    let host = share_host(&world);
    let (tree, document) = world
        .content
        .file_trees
        .iter_mut()
        .find_map(|t| {
            let tree = t.id.clone();
            let entry = t.entries.iter_mut().find(|e| e.text.is_some())?;
            Some((tree, entry))
        })
        .expect("a file with text");
    document.text = Some("password {{token:t-1}}".into());
    let document = DocumentRef {
        tree,
        path: document.path.clone(),
    };
    // A mailbox somebody of the persona reads, with a message of its inbox.
    let mailbox = world.content.mailboxes.first().expect("a mailbox").clone();
    let owner = world
        .people
        .iter()
        .find(|p| p.id == mailbox.owner)
        .expect("its owner")
        .clone();
    let message = world
        .content
        .messages
        .iter_mut()
        .find(|m| m.deliveries.iter().any(|d| d.mailbox == mailbox.id))
        .expect("a message");
    for delivery in &mut message.deliveries {
        delivery.folder = FolderKind::Inbox;
    }
    message.attachments = vec![Attachment {
        name: "notes.txt".into(),
        mime: "text/plain".into(),
        size: 20,
        document: Some(document),
    }];
    let mut persona = rsh_world::derive_persona(&world, &host).expect("persona");
    persona.accounts = vec![
        serde_json::from_value(serde_json::json!({
            "username": owner.account, "password": "x", "role": "user", "honey": true,
            "services": ["imap"],
        }))
        .expect("account"),
    ];
    persona.content_roots = vec![
        serde_json::from_value(serde_json::json!({
            "name": "mail",
            "source": format!("world:{}/mailboxes/{}", world.meta.id, mailbox.id),
        }))
        .expect("root"),
    ];
    let view = DecoyWorld::new(Arc::new(world), Arc::new(persona));
    let spec: mail::WorldMail = serde_yaml_ng::from_str(
        "{ roots: [mail], folders: { inbox: INBOX, sent: Sent, drafts: Drafts, \
         deleted: Trash, archive: Archive }, uid_validity: 7 }",
    )
    .expect("spec");
    let why = mail::content(&view, &spec).expect_err("an unfilled attachment");
    assert!(why.contains("attachment `notes.txt`"), "{why}");
}
