//! Access-control data: seeded from manifests, stored per file, bounded in all.

mod common;

use base64::Engine as _;
use common::*;
use proptest::prelude::*;
use rsh_vfs::*;

fn b64(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

/// A self-relative descriptor header followed by `extra` bytes. It only has to pass the
/// header check: the filesystem does not interpret it.
fn descriptor(tag: u8, extra: usize) -> Vec<u8> {
    let mut d = vec![0u8; 20 + extra];
    d[0] = 1;
    d[2] = 0x80;
    d[3] = tag;
    d
}

/// The Windows tree with descriptors on the drive, a directory and a file.
fn manifest() -> String {
    let entry = |path: &str, kind: &str, tag: u8| {
        format!(
            "  - path: '{path}'\n    type: {kind}\n    security: {{ format: windows_self_relative, data_base64: \"{}\" }}\n",
            b64(&descriptor(tag, 0))
        )
    };
    format!(
        "{ADS}{}{}{}  - {{ path: 'C:\\sd\\second.txt', type: hardlink, target: 'C:\\sd\\file.txt' }}\n",
        entry(r"C:\", "dir", 1),
        entry(r"C:\sd", "dir", 2),
        entry(r"C:\sd\file.txt", "file", 3),
    )
}

fn fx() -> Fx {
    Fx::with(&manifest(), config("fs-sd", WorldMode::Private))
}

async fn get(f: &Fx, a: &Actor, p: &str) -> Option<Vec<u8>> {
    f.vfs
        .security(a, &f.cwd(), p, true)
        .await
        .unwrap()
        .map(|s| s.data)
}

fn sd(data: Vec<u8>) -> Option<SecurityDescriptor> {
    Some(SecurityDescriptor {
        format: SecurityFormat::WindowsSelfRelative,
        data,
    })
}

#[tokio::test]
async fn manifests_seed_descriptors() {
    let f = fx();
    let a = actor("a");
    let cwd = f.cwd();
    assert_eq!(get(&f, &a, r"C:\").await, Some(descriptor(1, 0)));
    assert_eq!(get(&f, &a, r"C:\sd").await, Some(descriptor(2, 0)));
    assert_eq!(get(&f, &a, r"C:\sd\file.txt").await, Some(descriptor(3, 0)));
    assert_eq!(
        get(&f, &a, r"C:\sd\second.txt").await,
        Some(descriptor(3, 0))
    );
    assert_eq!(get(&f, &a, r"C:\data\plain.txt").await, None);
    // A new entry has none.
    f.vfs
        .write_file(&a, &cwd, r"C:\sd\new", b"x")
        .await
        .unwrap();
    assert_eq!(get(&f, &a, r"C:\sd\new").await, None);
    // Changes and copy-ups keep what was there.
    f.vfs
        .append(&a, &cwd, r"C:\sd\file.txt", b"more", false)
        .await
        .unwrap();
    assert_eq!(
        get(&f, &a, r"C:\sd\second.txt").await,
        Some(descriptor(3, 0))
    );
    f.vfs
        .set_security(&a, &cwd, r"C:\sd\second.txt", sd(descriptor(9, 4)), true)
        .await
        .unwrap();
    assert_eq!(get(&f, &a, r"C:\sd\file.txt").await, Some(descriptor(9, 4)));
    f.vfs.evict(&a).await.unwrap();
    let g = f.restart();
    assert_eq!(get(&g, &a, r"C:\sd\file.txt").await, Some(descriptor(9, 4)));
    assert_eq!(
        get(&g, &a, r"C:\sd\second.txt").await,
        Some(descriptor(9, 4))
    );
    assert_eq!(get(&g, &a, r"C:\sd").await, Some(descriptor(2, 0)));
}

#[tokio::test]
async fn links_do_not_multiply_a_descriptor() {
    let f = fx();
    let a = actor("a");
    let cwd = f.cwd();
    f.vfs
        .write_file(&a, &cwd, r"C:\temp\f", b"x")
        .await
        .unwrap();
    f.vfs
        .set_security(&a, &cwd, r"C:\temp\f", sd(descriptor(1, 30_000)), true)
        .await
        .unwrap();
    for i in 0..5 {
        f.vfs
            .link(&a, &cwd, r"C:\temp\f", &format!(r"C:\temp\l{i}"))
            .await
            .unwrap();
    }
    let snap = f.vfs.snapshot(&a).await.unwrap();
    let json = serde_json::to_string(&snap).unwrap();
    // One copy, written as a list of numbers.
    assert!(json.len() < 100_000, "{}", json.len());
    f.vfs.unlink(&a, &cwd, r"C:\temp\f").await.unwrap();
    assert_eq!(
        get(&f, &a, r"C:\temp\l4").await,
        Some(descriptor(1, 30_000))
    );
}

#[tokio::test]
async fn descriptors_are_bounded_in_all() {
    let mut cfg = config("fs-sd", WorldMode::Private);
    cfg.limits.max_security_bytes = 1000;
    let f = Fx::with(&manifest(), cfg);
    let a = actor("a");
    let cwd = f.cwd();
    let set = |p: &'static str, extra: usize| {
        let f = &f;
        let a = &a;
        let cwd = cwd.clone();
        async move {
            f.vfs
                .set_security(a, &cwd, p, sd(descriptor(1, extra)), true)
                .await
        }
    };
    set(r"C:\temp", 480).await.unwrap();
    set(r"C:\data", 380).await.unwrap();
    assert_eq!(set(r"C:\data\plain.txt", 100).await, Err(VfsError::NoSpace));
    assert_eq!(get(&f, &a, r"C:\data\plain.txt").await, None);
    // Replacing with something no larger, and clearing, always work.
    set(r"C:\temp", 480).await.unwrap();
    set(r"C:\temp", 0).await.unwrap();
    set(r"C:\data\plain.txt", 100).await.unwrap();
}

#[test]
fn bad_manifest_descriptors_are_refused() {
    let load = |yaml: String| {
        Manifest::from_yaml(&yaml)
            .and_then(BaseTree::from_manifest)
            .is_ok()
    };
    assert!(load(manifest()));
    let entry = |data: String| {
        format!(
            "{ADS}  - path: 'C:\\bad'\n    type: file\n    security: {{ format: windows_self_relative, data_base64: \"{data}\" }}\n"
        )
    };
    assert!(load(entry(b64(&descriptor(1, 8)))));
    assert!(!load(entry("not base64!".into())));
    assert!(!load(entry(b64(&[1, 0, 0]))));
    assert!(!load(entry(b64(&descriptor(1, 64 * 1024)))));
    let on_link = manifest().replace(
        "target: 'C:\\sd\\file.txt' }",
        &format!(
            "target: 'C:\\sd\\file.txt', security: {{ format: windows_self_relative, data_base64: \"{}\" }} }}",
            b64(&descriptor(1, 0))
        ),
    );
    assert_ne!(on_link, manifest());
    assert!(!load(on_link));
}

proptest! {
    /// Any text in a manifest's security field loads or is refused, without a panic.
    #[test]
    fn arbitrary_security_specs_never_panic(
        data in prop_oneof![
            "[A-Za-z0-9+/=]{0,80}",
            prop::collection::vec(any::<u8>(), 0..80).prop_map(|v| b64(&v)),
            ".{0,40}",
        ],
        format in prop_oneof![Just(SecurityFormat::WindowsSelfRelative), Just(SecurityFormat::PosixAclXattr)],
    ) {
        let mut m = Manifest::from_yaml(ADS).unwrap();
        if let Some(e) = m.entries.first_mut() {
            e.security = Some(SecuritySpec { format, data_base64: data });
        }
        let _ = BaseTree::from_manifest(m);
    }
}

#[tokio::test]
async fn in_a_shared_world_one_actor_cannot_hold_every_descriptor_byte() {
    let mut cfg = config("fs-sd", WorldMode::Shared);
    cfg.limits.max_security_bytes = 1000;
    let f = Fx::with(&manifest(), cfg);
    let (a, b) = (actor("a"), actor("b"));
    let cwd = f.cwd();
    let blob = |n: usize| sd(vec![1; n]);
    let set = |who: &Actor, path: &'static str, data| {
        let (vfs, who, cwd) = (f.vfs.clone(), who.clone(), cwd.clone());
        async move { vfs.set_security(&who, &cwd, path, data, true).await }
    };
    // A quarter of the world's allowance, 250 bytes, is one actor's share.
    set(&a, r"C:\data\plain.txt", blob(200)).await.unwrap();
    assert_eq!(set(&a, r"C:\temp", blob(100)).await, Err(VfsError::NoSpace));
    set(&b, r"C:\temp", blob(100)).await.unwrap();
    // Taking over another's descriptor counts against the one who stores it.
    set(&b, r"C:\data\plain.txt", blob(150)).await.unwrap();
    assert_eq!(
        set(&b, r"C:\sd\second.txt", blob(20)).await,
        Err(VfsError::NoSpace)
    );
    set(&a, r"C:\sd\second.txt", blob(250)).await.unwrap();
    // Removing always works and gives the room back.
    set(&a, r"C:\sd\second.txt", None).await.unwrap();
    set(&a, r"C:\sd\second.txt", blob(250)).await.unwrap();
}

/// The names of a hard-linked file keep no copy of its descriptor, so it counts once,
/// however many names it has.
#[tokio::test]
async fn a_hard_linked_descriptor_is_counted_once() {
    let mut cfg = config("fs-sd", WorldMode::Private);
    cfg.limits.max_security_bytes = 1000;
    let base = format!(
        "{ADS}  - path: 'C:\\big\\one.txt'\n    type: file\n    content: {{ inline: x }}\n    \
         security: {{ format: windows_self_relative, data_base64: \"{}\" }}\n  \
         - {{ path: 'C:\\big\\two.txt', type: hardlink, target: 'C:\\big\\one.txt' }}\n",
        b64(&descriptor(1, 380))
    );
    let f = Fx::with(&base, cfg);
    let a = actor("a");
    let cwd = f.cwd();
    let v = &f.vfs;
    // Changing the content brings the linked file into the overlay, descriptor and all.
    v.write_file(&a, &cwd, r"C:\big\one.txt", b"changed")
        .await
        .unwrap();
    v.set_security(&a, &cwd, r"C:\temp", sd(vec![1; 300]), true)
        .await
        .unwrap();
}
