//! Writes the files of one host of a world built from a catalogue into a directory, so that
//! real programs can judge them (`capture/debian-13/verify.sh`).
//!
//! usage: `export-host CATALOGUE APPLICATION OUTDIR [SEED]`, with APPLICATION one of the
//! server applications of the Debian catalogue; the first host that runs it is written.
//!
//! `OUTDIR` must not exist. It receives `root/` (the files that have content, under their
//! absolute paths), `manifest.tsv` (path, kind, octal mode, uid, gid, link target of what is
//! to be applied), `tree.tsv` (path, kind, octal mode, owner and group names of every entry)
//! and `host.tsv` (name and application). No link is created, so nothing written can leave
//! `OUTDIR`. Token slots are filled first, as a deployment does.

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use rsh_world::catalog::Catalog;
use rsh_world::hostfs::{FsKind, HostFs};
use rsh_world::model::HostRole;
use rsh_world::spec::{ProductSpec, WorldSpec};
use rsh_world::{DeterministicMinter, Packs, fill_tokens, generate};

/// Every application of the catalogue, with a role that runs it.
const APPLICATIONS: [(&str, HostRole); 9] = [
    ("postfix", HostRole::MailServer),
    ("samba", HostRole::FileServer),
    ("apache2", HostRole::WebServer),
    ("nginx", HostRole::Monitoring),
    ("postgresql", HostRole::Database),
    ("mariadb", HostRole::Database),
    ("redis", HostRole::AppServer),
    ("slapd", HostRole::AppServer),
    ("vsftpd", HostRole::Backup),
];

/// The entries that the checkers read.
const EXPORTED: [&str; 7] = [
    "/etc",
    "/var/lib/dpkg",
    "/var/mail",
    "/home",
    "/root",
    "/var/log",
    "/srv",
];

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = run(&args) {
        eprintln!("export-host: {e}");
        std::process::exit(1);
    }
}

fn run(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let [catalogue, application, out, rest @ ..] = args else {
        return Err("usage: export-host CATALOGUE APPLICATION OUTDIR [SEED]".into());
    };
    if !APPLICATIONS.iter().any(|(a, _)| a == application) {
        return Err("unknown application".into());
    }
    let seed = rest.first().map_or(Ok(7), |s| s.parse::<u64>())?;
    let catalog = Catalog::from_yaml_str(&std::fs::read_to_string(catalogue)?)?;
    let reference = rsh_core::Timestamp::from_unix_seconds(1_798_452_000).ok_or("time")?;
    let mut spec = WorldSpec::new("export", "retail", "fr", 60, reference);
    spec.public_ranges = vec!["198.51.100.0/24".parse()?];
    for (product, r) in APPLICATIONS {
        spec.products.push(ProductSpec {
            product: product.into(),
            role: r,
            count: 1,
            exposed: false,
            site: None,
        });
    }
    let mut world = generate(seed, &spec, &Packs::builtin()?, &catalog)?;
    fill_tokens(&mut world, &mut DeterministicMinter::new(b"export-host"))?;
    let host = world
        .content
        .host_systems
        .iter()
        .filter(|s| s.layers.iter().any(|l| l == application))
        .find_map(|s| world.hosts.iter().find(|h| h.id == s.host))
        .ok_or("no host runs the application")?;
    let fs = HostFs::of(&world, &host.id)?;

    let out = PathBuf::from(out);
    std::fs::create_dir(&out)?;
    let root = out.join("root");
    std::fs::create_dir(&root)?;
    let mut manifest = String::new();
    let mut tree = String::new();
    for e in fs.entries() {
        let kept = EXPORTED
            .iter()
            .any(|p| e.path == *p || e.path.starts_with(&format!("{p}/")));
        // Only plain absolute paths are written.
        let plain = e.path.starts_with('/')
            && e.path
                .split('/')
                .skip(1)
                .all(|c| !c.is_empty() && c != "." && c != ".." && !c.contains(['\t', '\n']));
        let kind = match e.kind {
            FsKind::Dir => "d",
            FsKind::File => "f",
            FsKind::Link => "l",
        };
        if plain {
            writeln!(
                tree,
                "{}\t{kind}\t{:o}\t{}\t{}",
                e.path,
                e.mode,
                fs.user_name(e.uid).unwrap_or("?"),
                fs.group_name(e.gid).unwrap_or("?"),
            )?;
        }
        if !kept || !plain {
            continue;
        }
        if e.kind == FsKind::File && e.content.is_none() {
            continue;
        }
        writeln!(
            manifest,
            "{}\t{kind}\t{:o}\t{}\t{}\t{}",
            e.path,
            e.mode,
            e.uid,
            e.gid,
            e.target.as_deref().unwrap_or("")
        )?;
        if let Some(text) = &e.content {
            let at = root.join(Path::new(&e.path[1..]));
            if let Some(parent) = at.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(at, text)?;
        }
    }
    std::fs::write(out.join("manifest.tsv"), manifest)?;
    std::fs::write(out.join("tree.tsv"), tree)?;
    std::fs::write(
        out.join("host.tsv"),
        format!("{}\t{application}\n", host.fqdn),
    )?;
    println!("{} ({application}): {} entries", host.fqdn, fs.len());
    Ok(())
}
