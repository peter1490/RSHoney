#![cfg(all(
    feature = "svc-shell",
    feature = "svc-ftp",
    feature = "svc-windows",
    feature = "svc-mail",
    feature = "svc-directory"
))]
//! One generated world served by one decoy: SSH, FTP, SMB, IMAP, SMTP, LDAP and Kerberos
//! take their content from the world the control plane delivers, and have to agree on it.
//! Also what a descriptor or a world that does not fit is refused for, and how a new version
//! of the world takes over.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use rsh_base::{BoxFuture, Env, SystemEnv, Transport};
use rsh_core::Timestamp;
use rsh_core::digest::Sha256Digest;
use rsh_core::fleet::Surface;
use rsh_core::fleet::catalogue::{NodeCatalogue, NodeReport, ObjectRef, PersonaEntry, WorldEntry};
use rsh_farm::FarmError;
use rsh_farm::catalog::delivery::{CatalogueSource, FetchError};
use rsh_farm::config::NodeConfig;
use rsh_farm::desired::StateSource;
use rsh_farm::frontend::Endpoint;
use rsh_farm::node::{Node, NodeHandle, NodeOptions};
use rsh_recorder::MemorySink;
use rsh_world::model::{EntryKind, FileTree, FolderKind, Person, TreeKind, World};
use serde_json::{Value, json};

use crate::common::*;
use crate::svc_directory_support::{DirOpts, KDC, LDAP, Ldap, configure_directory};
use crate::svc_ftp_support::{FTP, Ftp, configure_ftp, passive_read, passive_write};
use crate::svc_mail_support::{Conn, IMAP, POP3, SMTP, configure_mail};
use crate::svc_shell_support::{OpenSsh, SSH_PORT, TELNET_PORT, TelnetClient, shell_catalog};
use crate::svc_windows_support::{SMB, SmbClient, configure_windows};

const WORLD: &str = "acme";
/// The password of the honey account the tests log in with (made up).
const PASSWORD: &str = "Tulip-Harbour-42";

// ---------------------------------------------------------------------------------------------
// The control plane
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Published {
    desired: Vec<u8>,
    catalogue: Option<Vec<u8>>,
    objects: BTreeMap<Sha256Digest, Vec<u8>>,
    reports: Vec<NodeReport>,
}

#[derive(Clone, Default)]
struct Cp(Arc<Mutex<Published>>);

impl StateSource for Cp {
    fn describe(&self) -> String {
        "test control plane".into()
    }

    fn fetch(&self) -> BoxFuture<'_, Result<Vec<u8>, FarmError>> {
        Box::pin(async move { Ok(self.0.lock().desired.clone()) })
    }
}

impl CatalogueSource for Cp {
    fn describe(&self) -> String {
        "test control plane".into()
    }

    fn catalogue(&self, _max: u64) -> BoxFuture<'_, Result<Option<Vec<u8>>, FetchError>> {
        Box::pin(async move { Ok(self.0.lock().catalogue.clone()) })
    }

    fn object(
        &self,
        sha256: Sha256Digest,
        _max: u64,
    ) -> BoxFuture<'_, Result<Vec<u8>, FetchError>> {
        Box::pin(async move {
            let cp = self.0.lock();
            cp.objects.get(&sha256).cloned().ok_or(FetchError::Missing)
        })
    }

    fn report<'a>(&'a self, report: &'a NodeReport) -> BoxFuture<'a, Result<(), FetchError>> {
        Box::pin(async move {
            self.0.lock().reports.push(report.clone());
            Ok(())
        })
    }
}

// ---------------------------------------------------------------------------------------------
// The world and the persona
// ---------------------------------------------------------------------------------------------

/// The world the control plane generates, with its honeytokens minted.
fn generate(seed: u64, minted: bool) -> World {
    let spec = rsh_world::WorldSpec::new(
        WORLD,
        "retail",
        "gb",
        12,
        Timestamp::from_unix_seconds(1_795_253_400).expect("time"),
    );
    let packs = rsh_world::Packs::builtin().expect("packs");
    let path = crate_dir().join("../rsh-world/tests/fixtures/illustrative-catalog.yaml");
    let text = std::fs::read_to_string(path).expect("catalogue");
    let catalog = rsh_world::Catalog::from_yaml_str(&text).expect("catalogue");
    let mut world = rsh_world::generate(seed, &spec, &packs, &catalog).expect("a world");
    if minted {
        let mut minter = rsh_world::DeterministicMinter::new(b"rsh-farm-tests");
        rsh_world::fill_tokens(&mut world, &mut minter).expect("tokens");
    }
    world
}

fn canonical(world: &World) -> Vec<u8> {
    rsh_world::freeze(world).expect("frozen").canonical
}

/// What the tests look at in a world: the file server, a person who reads mail, has a home
/// there and a shell history elsewhere, two files of its shares and the like.
struct Picked {
    host: rsh_world::model::Host,
    person: Person,
    shares: Vec<FileTree>,
    home: FileTree,
    shell: String,
    log: String,
    /// A text file of a share: tree name and path.
    text: (String, String, String),
    /// A file of a share without text: tree name, path, size.
    binary: (String, String, u64),
}

fn plain_name(s: &str) -> bool {
    s.chars()
        .all(|c| c.is_ascii_graphic() && !"\"$`\\'".contains(c) || c == ' ')
}

fn pick(world: &World) -> Picked {
    let shares_of = |h: &rsh_world::model::HostId| -> Vec<&FileTree> {
        world
            .content
            .file_trees
            .iter()
            .filter(|t| &t.host == h && t.kind == TreeKind::Share)
            .collect()
    };
    let host = world
        .hosts
        .iter()
        .max_by_key(|h| shares_of(&h.id).len())
        .expect("a host with shares");
    // A Linux host with a shell and an authentication log.
    let (shell, log) = world
        .content
        .shells
        .iter()
        .find_map(|s| {
            let log = world
                .content
                .log_streams
                .iter()
                .find(|l| l.host == s.host && l.path == "/var/log/auth.log")?;
            Some((s, log))
        })
        .expect("a Linux shell");
    let (person, home) = world
        .people
        .iter()
        .filter(|p| !p.disabled && p.left.is_none())
        .filter(|p| world.content.mailboxes.iter().any(|m| m.owner == p.id))
        .filter(|p| shell.histories.iter().any(|h| h.account == p.account))
        .find_map(|p| {
            let home = world.content.file_trees.iter().find(|t| {
                t.kind == TreeKind::Home && t.host == host.id && t.owner.as_ref() == Some(&p.id)
            })?;
            Some((p, home))
        })
        .expect("a person with mail, a home and a history");
    let shares = shares_of(&host.id);
    let files = || {
        shares.iter().flat_map(|t| {
            t.entries
                .iter()
                .filter(|e| e.kind == EntryKind::File && plain_name(&e.path) && plain_name(&t.name))
                .map(move |e| (*t, e))
        })
    };
    // A note with a planted value: reading it has to be reported.
    let planted = |text: &str| {
        world
            .tokens
            .placements
            .iter()
            .any(|p| text.contains(&p.value))
    };
    let (text_tree, text) = files()
        .find(|(_, e)| {
            e.text
                .as_ref()
                .is_some_and(|t| t.len() <= 4096 && planted(t))
        })
        .expect("a text file with a honeytoken");
    let (bin_tree, binary) = files()
        .find(|(_, e)| e.text.is_none() && (1..=32_768).contains(&e.size))
        .expect("a binary file");
    let chosen: Vec<FileTree> = shares
        .iter()
        .filter(|t| t.id == text_tree.id || t.id == bin_tree.id)
        .map(|t| (*t).clone())
        .collect();
    Picked {
        host: host.clone(),
        person: person.clone(),
        home: home.clone(),
        shell: shell.id.to_string(),
        log: log.id.to_string(),
        text: (
            text_tree.name.clone(),
            text.path.clone(),
            text.text.clone().unwrap_or_default(),
        ),
        binary: (bin_tree.name.clone(), binary.path.clone(), binary.size),
        shares: chosen,
    }
}

/// The persona the control plane derives for the host, with the honey account added.
fn persona(world: &World, picked: &Picked, id: rsh_core::ids::PersonaId) -> Vec<u8> {
    let mut p = rsh_world::derive_persona(world, &picked.host.id).expect("persona");
    p.id = Some(id);
    let fqdn = p.fqdn();
    let mut value = serde_json::to_value(&p).expect("json");
    value["certificates"] = ["ftp", "ldap", "mail"]
        .iter()
        .map(|id| {
            json!({
                "id": id,
                "template": "illustrative-chain-rsa",
                "subject_cn": fqdn,
                "subject_alt_names": [fqdn],
                "not_before": "2026-01-01T00:00:00Z",
                "not_after": "2030-01-01T00:00:00Z",
            })
        })
        .collect();
    let account = &picked.person.account;
    let accounts = value["accounts"].as_array_mut().expect("accounts");
    accounts.retain(|a| a["username"].as_str() != Some(account));
    accounts.push(json!({
        "username": account,
        "password": PASSWORD,
        "role": "user",
        "honey": true,
        "services": ["*"],
        "display_name": picked.person.display_name,
        "email": picked.person.email,
    }));
    let world_id = &world.meta.id;
    let mut roots: Vec<Value> = picked
        .shares
        .iter()
        .chain([&picked.home])
        .map(|t| {
            json!({
                "name": t.name,
                "source": format!("world:{world_id}/file_trees/{}", t.id),
            })
        })
        .collect();
    // `mailboxes/*` is those of the persona's host: the mail server's, not this one's.
    for (i, mailbox) in world.content.mailboxes.iter().enumerate() {
        roots.push(json!({
            "name": format!("mailbox-{i}"),
            "source": format!("world:{world_id}/mailboxes/{}", mailbox.id),
        }));
    }
    for (name, source) in [
        ("shell", format!("world:{world_id}/shells/{}", picked.shell)),
        (
            "log-auth",
            format!("world:{world_id}/log_streams/{}", picked.log),
        ),
    ] {
        roots.push(json!({ "name": name, "source": source }));
    }
    value["content_roots"] = roots.into();
    serde_json::to_vec(&value).expect("json")
}

// ---------------------------------------------------------------------------------------------
// The node
// ---------------------------------------------------------------------------------------------

fn fixtures() -> PathBuf {
    crate_dir().join("tests/fixtures/svc-world")
}

/// Every descriptor of the services the decoy serves; `overrides` replace fixtures by name
/// (descriptor kind, file).
fn configure(c: &mut NodeConfig, overrides: &[(String, PathBuf)]) {
    c.catalog.personas.clear();
    shell_catalog(c);
    configure_ftp(c, None);
    configure_windows(c);
    configure_mail(c);
    configure_directory(
        c,
        &DirOpts {
            ldap: None,
            kerberos: None,
            surfaces: Vec::new(),
            channel: false,
        },
    );
    let fx = fixtures();
    let mut put = |kind: &str, name: &str, path: PathBuf| {
        c.catalog
            .descriptors
            .entry(kind.into())
            .or_default()
            .insert(name.into(), path);
    };
    let profile = "illustrative-gateway";
    for (kind, file) in [
        ("ssh", "illustrative-world-ssh.yaml"),
        ("telnet", "illustrative-world-telnet.yaml"),
        ("pop3", "illustrative-world-pop3.yaml"),
        ("ftp", "illustrative-world-ftp.yaml"),
        ("smb", "illustrative-world-smb.yaml"),
        ("imap", "illustrative-world-imap.yaml"),
        ("smtp", "illustrative-world-smtp.yaml"),
        ("ldap", "illustrative-world-ldap.yaml"),
        ("kerberos", "illustrative-world-kerberos.yaml"),
    ] {
        put(kind, profile, fx.join(file));
    }
    let windows = crate_dir().join("tests/fixtures/svc-windows");
    for (kind, name, path) in [
        (
            "vfs-manifest",
            "illustrative-world-root",
            fx.join("illustrative-world-root.yaml"),
        ),
        (
            "vfs-manifest",
            "illustrative-world-ftp-root",
            fx.join("illustrative-world-ftp-root.yaml"),
        ),
        (
            "vfs-manifest",
            "illustrative-share-nwt-empty",
            windows.join("illustrative-share-nwt-empty.yaml"),
        ),
        (
            "mailbox-seed",
            "illustrative-world-mail",
            fx.join("illustrative-world-mail.yaml"),
        ),
        (
            "ldap-directory",
            "illustrative-world-directory",
            fx.join("illustrative-world-directory.yaml"),
        ),
        (
            "kerberos-directory",
            "illustrative-world-principals",
            fx.join("illustrative-world-principals.yaml"),
        ),
    ] {
        put(kind, name, path);
    }
    // The captured OpenSSH persona serves SFTP and SCP; the shell tests' one does not.
    put(
        "ssh-persona",
        "captured-openssh-10.0p1",
        crate_dir().join("../rsh-proto-ssh/tests/fixtures/captured-openssh-10.0p1/persona.yaml"),
    );
    for (kind, path) in overrides {
        let kind = kind.as_str();
        put(kind, profile, path.clone());
    }
}

fn surfaces() -> Vec<Surface> {
    [
        (SSH_PORT, Transport::Tcp, "ssh"),
        (TELNET_PORT, Transport::Tcp, "telnet"),
        (POP3, Transport::Tcp, "pop3"),
        (FTP, Transport::Tcp, "ftp"),
        (SMB, Transport::Tcp, "smb"),
        (IMAP, Transport::Tcp, "imap"),
        (SMTP, Transport::Tcp, "smtp"),
        (LDAP, Transport::Tcp, "ldap"),
        (KDC, Transport::Tcp, "kerberos"),
        (KDC, Transport::Udp, "kerberos"),
    ]
    .into_iter()
    .map(|(port, transport, protocol)| Surface {
        port,
        transport,
        protocol: protocol.into(),
        tls: None,
    })
    .collect()
}

struct Lab {
    cp: Cp,
    fleet: Fleet,
    dir: tempfile::TempDir,
    sink: Arc<MemorySink>,
    events: Arc<TestPublisher>,
}

impl Lab {
    fn new() -> Self {
        Self {
            cp: Cp::default(),
            fleet: Fleet::new(),
            dir: tempfile::tempdir().expect("tempdir"),
            sink: Arc::new(MemorySink::new()),
            events: Arc::new(TestPublisher::default()),
        }
    }

    /// Publishes `generation`: the decoy with `surfaces`, its persona and the world.
    fn publish(&self, generation: u64, surfaces: Vec<Surface>, persona: &[u8], world: &[u8]) {
        let decoy = self.fleet.decoy_with(&self.fleet.decoy, DECOY_IP, surfaces);
        let mut cp = self.cp.0.lock();
        let mut catalogue = NodeCatalogue::empty(generation, Timestamp::now(&SystemEnv::new()));
        let object = ObjectRef::of(persona);
        catalogue.personas.push(PersonaEntry {
            id: self.fleet.persona,
            sha256: object.sha256,
            size: object.size,
        });
        cp.objects.insert(object.sha256, persona.to_vec());
        let object = ObjectRef::of(world);
        catalogue.worlds.push(WorldEntry {
            id: WORLD.into(),
            sha256: object.sha256,
            size: object.size,
        });
        cp.objects.insert(object.sha256, world.to_vec());
        let document = catalogue
            .sign(&self.fleet.key, &self.fleet.key_id)
            .expect("sign");
        cp.catalogue = Some(serde_json::to_vec(&document).expect("json"));
        cp.desired = self
            .fleet
            .signed(&self.fleet.state(generation, vec![decoy]));
    }

    fn config(&self, overrides: &[(String, PathBuf)]) -> NodeConfig {
        let mut c = base_config(self.dir.path(), &self.fleet);
        configure(&mut c, overrides);
        c.limits.max_session_ms = 120_000;
        c
    }

    async fn start(&self, config: NodeConfig) -> NodeHandle {
        let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
        let mut options = NodeOptions::new(env);
        options.publisher = Some(self.events.clone());
        options.object_sink = Some(self.sink.clone());
        options.sources = Some(vec![Arc::new(self.cp.clone())]);
        options.catalogue_source = Some(Arc::new(self.cp.clone()));
        Node::start(config, options).await.expect("node start")
    }

    /// What `--check` says about the decoy, with what the node stored of the delivery.
    async fn check(&self, mut config: NodeConfig) -> String {
        // The control plane itself is not reached: the stored copies are read.
        let token = self.dir.path().join("node-token");
        std::fs::write(&token, "rshn_test\n").expect("token");
        config.desired_state.url = Some("https://127.0.0.1:9/".into());
        config.desired_state.file = None;
        config.desired_state.token_file = Some(token);
        let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
        let report = rsh_farm::check::check(&config, env).await;
        report
            .decoys
            .iter()
            .filter_map(|d| d.detail.clone())
            .chain(report.errors.clone())
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn report(&self) -> NodeReport {
        self.cp.0.lock().reports.last().cloned().expect("a report")
    }

    fn published_events(&self) -> Vec<Value> {
        self.events
            .messages()
            .iter()
            .filter_map(|m| serde_json::from_slice(&m.payload).ok())
            .collect()
    }
}

fn addr(node: &NodeHandle, port: u16) -> std::net::SocketAddr {
    node.bound(&Endpoint::tcp(decoy_addr(DECOY_IP, port)))
        .unwrap_or_else(|| panic!("port {port} is not bound"))
}

fn top_level(tree: &FileTree) -> BTreeSet<String> {
    tree.entries
        .iter()
        .filter(|e| !e.path.contains('/'))
        .map(|e| e.path.clone())
        .collect()
}

/// The raw standard output of `command` over SSH.
async fn ssh_bytes(ssh: &OpenSsh, port: u16, user: &str, command: &str) -> Vec<u8> {
    let mut c = ssh.command(port, user, PASSWORD, false, &[]);
    c.arg(command);
    let out = tokio::time::timeout(Duration::from_secs(60), c.output())
        .await
        .unwrap_or_else(|_| panic!("ssh timed out running {command:?}"))
        .unwrap_or_else(|e| panic!("ssh: {e}"));
    assert!(
        out.status.success(),
        "{command}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn lines(bytes: &[u8]) -> BTreeSet<String> {
    String::from_utf8_lossy(bytes)
        .lines()
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

/// An SMB session on `share` of the node.
async fn smb_session(node: &NodeHandle, user: &str, share: &str) -> SmbClient {
    let mut c = SmbClient::tcp(addr(node, SMB)).await;
    c.negotiate_21().await;
    let r = c.login(user, "", PASSWORD).await;
    assert_eq!(r.status(), 0, "SMB login");
    let r = c.tree_connect(share).await;
    assert_eq!(r.status(), 0, "share {share}");
    c
}

fn smb_path(path: &str) -> String {
    path.replace('/', "\\")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_world_is_the_same_over_every_protocol() {
    let world = generate(7, true);
    let picked = pick(&world);
    let lab = Lab::new();
    lab.publish(
        1,
        surfaces(),
        &persona(&world, &picked, lab.fleet.persona),
        &canonical(&world),
    );
    let node = lab.start(lab.config(&[])).await;
    let report = lab.report();
    if !report.failed.is_empty() {
        panic!("{}", lab.check(lab.config(&[])).await);
    }
    assert_eq!(report.problems, vec![], "{report:?}");

    let account = picked.person.account.clone();
    let (text_share, text_path, text) = picked.text.clone();
    let (bin_share, bin_path, bin_size) = picked.binary.clone();

    // SMB: the listing of the share trees and the two files.
    let mut smb_text = smb_session(&node, &account, &text_share).await;
    let listed: BTreeSet<String> = smb_text
        .list("")
        .await
        .into_iter()
        .filter(|n| n != "." && n != "..")
        .collect();
    let tree = picked
        .shares
        .iter()
        .find(|t| t.name == text_share)
        .expect("the tree");
    assert_eq!(listed, top_level(tree), "SMB listing");
    let modified = tree
        .entries
        .iter()
        .find(|e| e.path == text_path)
        .map(|e| e.modified)
        .expect("the note's entry");
    let opened = smb_text
        .create(&smb_path(&text_path), 0x0012_0089, 1, 0x40)
        .await;
    assert_eq!(opened.status(), 0);
    // LastWriteTime of the CREATE response: 100 ns units since 1601.
    let written = crate::svc_windows_support::le64(opened.body(), 24);
    let epoch = modified.unix_seconds() + 11_644_473_600;
    assert_eq!(
        written / 10_000_000,
        u64::try_from(epoch).expect("after 1601"),
        "SMB date"
    );
    smb_text.close(opened.file_id()).await;
    let (status, smb_text_bytes) = smb_text.read_file(&smb_path(&text_path)).await;
    assert_eq!(status, 0);
    assert_eq!(smb_text_bytes, text.as_bytes());
    let mut smb_bin = smb_session(&node, &account, &bin_share).await;
    let (status, binary) = smb_bin.read_file(&smb_path(&bin_path)).await;
    assert_eq!(status, 0);
    assert_eq!(binary.len() as u64, bin_size);

    // FTP: the same names and bytes, and the home tree as the account's home.
    let mut ftp = Ftp::tcp(addr(&node, FTP)).await;
    ftp.reply().await;
    assert_eq!(ftp.login(&account, PASSWORD).await.code, 230);
    // The persona's server chroots into the home directory.
    let (names, _, done) = passive_read(&mut ftp, "NLST /").await;
    assert_eq!(done.code, 226);
    let home: BTreeSet<String> = lines(&names)
        .iter()
        .map(|n| n.trim_start_matches('/').to_owned())
        .collect();
    for name in top_level(&picked.home) {
        assert!(home.contains(&name), "{name} in {home:?}");
    }
    assert_eq!(ftp.cmd("QUIT").await.code, 221);
    let mut ftp = Ftp::tcp(addr(&node, FTP)).await;
    ftp.reply().await;
    assert_eq!(ftp.login("anonymous", "x@y").await.code, 230);
    // The anonymous root is `/srv/ftp`, where the shares are mounted.
    let (names, _, _) = passive_read(&mut ftp, &format!("NLST /{text_share}")).await;
    let names: BTreeSet<String> = lines(&names)
        .iter()
        .map(|n| n.rsplit('/').next().unwrap_or(n).to_owned())
        .collect();
    assert_eq!(names, top_level(tree), "FTP listing");
    assert_eq!(ftp.cmd("TYPE I").await.code, 200);
    let mdtm = ftp.cmd(&format!("MDTM /{text_share}/{text_path}")).await;
    let at = modified.as_offset_date_time();
    let stamp = format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second()
    );
    assert_eq!(mdtm.code, 213, "{mdtm:?}");
    assert!(mdtm.text().ends_with(&stamp), "{mdtm:?} {stamp}");
    let (ftp_text, _, _) = passive_read(&mut ftp, &format!("RETR /{text_share}/{text_path}")).await;
    assert_eq!(ftp_text, text.as_bytes());
    let (ftp_bin, _, _) = passive_read(&mut ftp, &format!("RETR /{bin_share}/{bin_path}")).await;
    assert_eq!(ftp_bin, binary, "the same file over FTP and SMB");

    // SSH: accounts, host name, the same files, the histories and the log.
    if let Some(ssh) = OpenSsh::find() {
        let port = addr(&node, SSH_PORT).port();
        let out = ssh_bytes(&ssh, port, &account, "cat /etc/passwd; hostname").await;
        let out = String::from_utf8_lossy(&out).into_owned();
        assert!(
            out.lines().any(|l| l.starts_with(&format!("{account}:x:"))),
            "{out}"
        );
        assert_eq!(
            out.lines().last(),
            Some(picked.host.hostname.to_ascii_lowercase().as_str()),
            "{out}"
        );
        let out = ssh_bytes(
            &ssh,
            port,
            &account,
            &format!("ls -1 \"/srv/ftp/{text_share}\""),
        )
        .await;
        assert_eq!(lines(&out), top_level(tree), "SSH listing");
        let out = ssh_bytes(
            &ssh,
            port,
            &account,
            &format!("cat \"/srv/ftp/{text_share}/{text_path}\""),
        )
        .await;
        assert_eq!(out, text.as_bytes());
        let out = ssh_bytes(
            &ssh,
            port,
            &account,
            &format!("cat \"/srv/ftp/{bin_share}/{bin_path}\""),
        )
        .await;
        assert_eq!(out, binary, "the same file over SSH and SMB");
        sftp_reads(
            &ssh,
            port,
            &account,
            &[
                (
                    format!("/srv/ftp/{text_share}/{text_path}"),
                    text.as_bytes(),
                ),
                (format!("/srv/ftp/{bin_share}/{bin_path}"), &binary),
            ],
        )
        .await;
        let shell = world
            .content
            .shells
            .iter()
            .find(|s| s.id.to_string() == picked.shell)
            .expect("shell");
        let history = shell
            .histories
            .iter()
            .find(|h| h.account == account)
            .expect("history");
        let out = ssh_bytes(
            &ssh,
            port,
            &account,
            &format!("cat /home/{account}/.bash_history"),
        )
        .await;
        let out = String::from_utf8_lossy(&out).into_owned();
        for command in &history.commands {
            assert!(out.contains(command), "{command}: {out}");
        }
        let out = ssh_bytes(&ssh, port, &account, "cat /var/log/auth.log").await;
        assert!(!out.is_empty(), "the authentication log");
    } else {
        eprintln!("SKIPPED: the SSH half of the world test: no OpenSSH client on PATH");
    }

    // IMAP: the mailbox the world gives the account.
    let mailbox = world
        .content
        .mailboxes
        .iter()
        .find(|m| m.owner == picked.person.id)
        .expect("mailbox");
    let inbox: Vec<&rsh_world::model::MailMessage> = world
        .content
        .messages
        .iter()
        .filter(|m| {
            m.deliveries
                .iter()
                .any(|d| d.mailbox == mailbox.id && d.folder == FolderKind::Inbox)
        })
        .collect();
    assert!(!inbox.is_empty());
    let mut imap = Conn::tcp(addr(&node, IMAP)).await;
    imap.imap_greeting().await;
    let r = imap.imap_login(&account, PASSWORD).await;
    assert!(r.starts_with("l1 OK"), "{r}");
    let (untagged, r) = imap.imap("a1", "SELECT INBOX").await;
    assert!(r.starts_with("a1 OK"), "{r}");
    let exists = format!("* {} EXISTS", inbox.len());
    assert!(untagged.contains(&exists), "{untagged:?}, want {exists}");
    let (untagged, r) = imap
        .imap(
            "a2",
            "FETCH 1:* BODY.PEEK[HEADER.FIELDS (MESSAGE-ID IN-REPLY-TO REFERENCES)]",
        )
        .await;
    assert!(r.starts_with("a2 OK"), "{r}");
    let fetched = untagged.join("\n");
    // The first field of each literal follows its `{size}` on the same line.
    let has_line = |line: &str| fetched.lines().any(|l| l.trim_end().ends_with(line));
    // One pair of brackets, whatever the world writes around its identifiers.
    let bracketed = |id: &str| format!("<{}>", id.trim_start_matches('<').trim_end_matches('>'));
    let mut replies = 0;
    for message in &inbox {
        let line = format!("Message-ID: {}", bracketed(&message.message_id));
        assert!(has_line(&line), "{line} in {fetched}");
        if let Some(parent) = message
            .in_reply_to
            .as_ref()
            .and_then(|id| world.content.messages.iter().find(|m| &m.id == id))
        {
            replies += 1;
            for name in ["In-Reply-To", "References"] {
                let line = format!("{name}: {}", bracketed(&parent.message_id));
                assert!(has_line(&line), "{line} in {fetched}");
            }
        }
    }
    assert!(replies > 0, "the inbox holds a reply");
    assert!(!fetched.contains("<<"), "{fetched}");

    // POP3: the same inbox.
    let mut pop = Conn::tcp(addr(&node, POP3)).await;
    pop.must_line().await;
    let r = pop.pop_login(&account, PASSWORD).await;
    assert!(r.starts_with("+OK"), "{r}");
    let stat = pop.pop("STAT").await;
    assert_eq!(
        stat.split_whitespace().nth(1),
        Some(inbox.len().to_string().as_str()),
        "{stat}"
    );

    // Telnet: the same file in the same tree.
    telnet_reads(
        addr(&node, TELNET_PORT),
        &account,
        &format!("/srv/ftp/{text_share}/{text_path}"),
        &text,
    )
    .await;

    // SMTP: the world's addresses are local, others of the domain are not.
    let mut smtp = Conn::tcp(addr(&node, SMTP)).await;
    smtp.smtp_hello("client.example.net").await;
    assert_eq!(smtp.smtp("MAIL FROM:<sender@example.net>").await.0, 250);
    let rcpt = format!("RCPT TO:<{}>", mailbox.address);
    assert_eq!(smtp.smtp(&rcpt).await.0, 250, "{rcpt}");
    let domain = mailbox.address.rsplit('@').next().expect("domain");
    let code = smtp
        .smtp(&format!("RCPT TO:<nobody-at-all@{domain}>"))
        .await
        .0;
    assert_eq!(code, 550);

    // LDAP: the same person, the same host.
    let base = world
        .domains
        .internal
        .split('.')
        .map(|l| format!("dc={l}"))
        .collect::<Vec<_>>()
        .join(",");
    let mut ldap = Ldap::tcp(addr(&node, LDAP)).await;
    let r = ldap.bind(&account, PASSWORD).await;
    assert_eq!(r.code, 0, "{r:?}");
    let found = ldap
        .search(
            &base,
            2,
            &format!("(uid={account})"),
            &["displayName", "mail"],
        )
        .await;
    assert_eq!(found.code(), 0, "{:?}", found.done);
    let dn = found.dns().first().cloned().expect("the person");
    assert_eq!(
        found.values(&dn, "displayName"),
        std::slice::from_ref(&picked.person.display_name)
    );
    assert_eq!(
        found.values(&dn, "mail"),
        std::slice::from_ref(&picked.person.email)
    );
    let fqdn = picked.host.fqdn.clone();
    let found = ldap
        .search(&base, 2, &format!("(dnsHostName={fqdn})"), &["dnsHostName"])
        .await;
    assert_eq!(found.dns().len(), 1, "the file server is in the directory");

    // Kerberos: the world's people are principals, with the honey account's password.
    let realm = world.domains.internal.to_uppercase();
    let other = world
        .people
        .iter()
        .find(|p| p.account != account && !p.disabled && p.left.is_none())
        .expect("another person");
    kerberos_checks(&node, &realm, &account, &other.account).await;

    node.shutdown().await;
    // The planted value in the note is reported by each service that served it, in the
    // session that read it.
    let events = lab.published_events();
    let protocols: BTreeMap<&str, &str> = events
        .iter()
        .filter_map(|e| {
            Some((
                e.pointer("/rshoney/session/id")?.as_str()?,
                e.pointer("/network/protocol")?.as_str()?,
            ))
        })
        .collect();
    let note = format!("{text_share}/{text_path}").to_lowercase();
    let reported: BTreeSet<&str> = of_dataset(&events, "rshoney.honeytoken")
        .into_iter()
        .filter(|e| {
            e.pointer("/rshoney/honeytoken/planted_in")
                .and_then(Value::as_str)
                .is_some_and(|p| p.to_lowercase().replace('\\', "/").ends_with(&note))
        })
        .filter_map(|e| {
            let session = e.pointer("/rshoney/honeytoken/planted_session")?.as_str()?;
            protocols.get(session).copied()
        })
        .collect();
    let mut served = vec!["smb", "ftp"];
    if OpenSsh::find().is_some() {
        served.push("ssh");
    }
    for protocol in served {
        assert!(reported.contains(protocol), "{protocol}: {reported:?}");
    }
}

/// The files over SFTP, byte for byte.
async fn sftp_reads(ssh: &OpenSsh, port: u16, user: &str, files: &[(String, &[u8])]) {
    let Some(sftp) = find_tool("sftp") else {
        eprintln!("SKIPPED: the SFTP half of the world test: no OpenSSH sftp client on PATH");
        return;
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let batch = dir.path().join("batch");
    let commands: String = files
        .iter()
        .enumerate()
        .map(|(i, (path, _))| {
            format!(
                "get \"{path}\" \"{}\"\n",
                dir.path().join(i.to_string()).display()
            )
        })
        .collect();
    std::fs::write(&batch, commands).expect("batch file");
    let mut c = tokio::process::Command::new(sftp);
    c.args(["-F", "/dev/null", "-P", &port.to_string()]);
    for option in [
        "UserKnownHostsFile=/dev/null",
        "GlobalKnownHostsFile=/dev/null",
        "StrictHostKeyChecking=no",
        "IdentityAgent=none",
        "PubkeyAuthentication=no",
        "PreferredAuthentications=password",
        "NumberOfPasswordPrompts=1",
        "BatchMode=no",
        "ConnectTimeout=10",
        "ControlMaster=no",
        "ControlPath=none",
    ] {
        c.arg("-o").arg(option);
    }
    c.arg("-b")
        .arg(&batch)
        .arg(format!("{user}@127.0.0.1"))
        .env("SSH_ASKPASS", ssh.dir.path().join("askpass.sh"))
        .env("SSH_ASKPASS_REQUIRE", "force")
        .env("DISPLAY", ":0")
        .env("HOME", ssh.dir.path())
        .env("RSH_TEST_PASSWORD", PASSWORD)
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true);
    let out = tokio::time::timeout(Duration::from_secs(60), c.output())
        .await
        .expect("sftp did not end")
        .expect("sftp");
    assert!(
        out.status.success(),
        "sftp: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    for (i, (path, expected)) in files.iter().enumerate() {
        let got = std::fs::read(dir.path().join(i.to_string())).expect("downloaded");
        assert_eq!(&got, expected, "SFTP {path}");
    }
}

/// The lines of `text` as a Telnet shell shows the file at `path`.
async fn telnet_reads(to: std::net::SocketAddr, user: &str, path: &str, text: &str) {
    let stream = tokio::net::TcpStream::connect(to).await.expect("telnet");
    let mut t = TelnetClient::new(stream);
    t.read_until("login: ").await.expect("login prompt");
    t.send(format!("{user}\r").as_bytes()).await;
    t.read_until("Password: ").await.expect("password prompt");
    t.send(format!("{PASSWORD}\r").as_bytes()).await;
    t.read_until("$ ").await.expect("a shell");
    t.send(format!("cat \"{path}\"; echo \"@do\"\"ne\"\r").as_bytes())
        .await;
    let out = t.read_until("@done").await.expect("the file");
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        assert!(out.contains(line), "{line}: {out}");
    }
}

async fn kerberos_checks(node: &NodeHandle, realm: &str, account: &str, other: &str) {
    use crate::svc_directory_support::krb_client as krb;
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("udp");
    let kdc = node
        .bound(&Endpoint::udp(decoy_addr(DECOY_IP, KDC)))
        .expect("kdc");
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs(),
    )
    .expect("time");
    let request = |name: &str| {
        let mut r = krb::Req::as_req(name, &[18], now);
        r.realm = realm.to_owned();
        r.sname = Some(krb::name(2, &["krbtgt", realm]));
        r
    };
    let ask = async |bytes: Vec<u8>| {
        udp.send_to(&bytes, kdc).await.expect("send");
        let mut buf = vec![0u8; 8192];
        let n = tokio::time::timeout(Duration::from_secs(10), udp.recv(&mut buf))
            .await
            .expect("a reply in time")
            .expect("recv");
        buf.truncate(n);
        krb::parse(&buf)
    };
    for name in [account, other] {
        let r = ask(request(name).encode()).await;
        assert_eq!(r.error_code(), Some(25), "{name} is a principal");
    }
    let r = ask(request("nobody-at-all").encode()).await;
    assert_eq!(r.error_code(), Some(6));
    let env = rsh_base::SystemEnv::new();
    let salt = format!("{realm}{account}");
    let key = krb::user_key(
        rsh_proto_kerberos::crypto::Etype::Aes256Sha1,
        PASSWORD,
        salt.as_bytes(),
    );
    let mut with_preauth = request(account);
    with_preauth.padata = vec![krb::enc_ts(&key, now, &env)];
    let r = ask(with_preauth.encode()).await;
    assert_eq!(r.error_code(), None, "the honey password opens a ticket");
}

// ---------------------------------------------------------------------------------------------
// What does not fit is refused
// ---------------------------------------------------------------------------------------------

/// A copy of a fixture descriptor with `from` replaced by `to`.
fn edited(dir: &std::path::Path, file: &str, from: &str, to: &str) -> PathBuf {
    let text = std::fs::read_to_string(fixtures().join(file)).expect("fixture");
    assert!(text.contains(from), "{file}: {from}");
    let path = dir.join(file);
    std::fs::write(&path, text.replace(from, to)).expect("write");
    path
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn missing_content_is_named_at_check() {
    let world = generate(7, true);
    let picked = pick(&world);
    let lab = Lab::new();
    let persona = persona(&world, &picked, lab.fleet.persona);
    lab.publish(1, surfaces(), &persona, &canonical(&world));
    // A first start stores what is delivered.
    let node = lab.start(lab.config(&[])).await;
    assert_eq!(lab.report().failed, vec![]);
    node.shutdown().await;

    let dir = tempfile::tempdir().expect("tempdir");
    let cases = [
        (
            "ftp",
            edited(
                dir.path(),
                "illustrative-world-ftp.yaml",
                "roots: [file_trees]",
                "roots: [no-such-root]",
            ),
            "world root `no-such-root` is not one of persona",
        ),
        (
            "imap",
            edited(
                dir.path(),
                "illustrative-world-imap.yaml",
                "store: illustrative-world-mail",
                "store: illustrative-world-mail-bad",
            ),
            "illustrative-world-mail-bad",
        ),
        (
            "smb",
            edited(
                dir.path(),
                "illustrative-world-smb.yaml",
                "  like: Public",
                "  like: NoSuchShare",
            ),
            "NoSuchShare is not a disk share",
        ),
        (
            "ssh",
            edited(
                dir.path(),
                "illustrative-world-ssh.yaml",
                "roots: [file_trees, shells, log_streams]",
                "roots: [directory]",
            ),
            "world root `directory` is not something this service serves",
        ),
    ];
    for (kind, path, expected) in cases {
        let said = lab.check(lab.config(&[(kind.to_owned(), path)])).await;
        assert!(said.contains(expected), "{kind}: {said}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_world_without_minted_tokens_is_not_served() {
    let minted = generate(7, true);
    let picked = pick(&minted);
    let unminted = generate(7, false);
    let lab = Lab::new();
    lab.publish(
        1,
        surfaces(),
        &persona(&minted, &picked, lab.fleet.persona),
        &canonical(&unminted),
    );
    let node = lab.start(lab.config(&[])).await;
    assert!(!lab.report().failed.is_empty(), "{:?}", lab.report());
    node.shutdown().await;
    let said = lab.check(lab.config(&[])).await;
    assert!(said.contains("honeytoken slot with no value"), "{said}");
}

// ---------------------------------------------------------------------------------------------
// A new version
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_world_applies_to_new_sessions_without_mixing() {
    let old = generate(7, true);
    let picked = pick(&old);
    let lab = Lab::new();
    let fleet_persona = persona(&old, &picked, lab.fleet.persona);
    lab.publish(1, surfaces(), &fleet_persona, &canonical(&old));
    let node = lab.start(lab.config(&[])).await;
    assert_eq!(lab.report().failed, vec![]);

    let account = picked.person.account.clone();
    let (share, path, text) = picked.text.clone();
    let mut before = smb_session(&node, &account, &share).await;
    let (status, read) = before.read_file(&smb_path(&path)).await;
    assert_eq!((status, read.as_slice()), (0, text.as_bytes()));

    // The same world with one note rewritten.
    let mut new = old.clone();
    let note = new
        .content
        .file_trees
        .iter_mut()
        .filter(|t| t.name == share && t.host == picked.host.id)
        .flat_map(|t| t.entries.iter_mut())
        .find(|e| e.path == path)
        .expect("the note");
    let changed = "rewritten for the second version\n".to_owned();
    note.size = changed.len() as u64;
    note.text = Some(changed.clone());
    lab.publish(2, surfaces(), &fleet_persona, &canonical(&new));
    node.poll_now().await.expect("poll");
    assert_eq!(lab.report().failed, vec![]);

    // The session opened before still reads its version, or is closed: never the new one.
    if let Some(r) = before
        .try_call(
            5,
            &SmbClient::create_body(&smb_path(&path), 0x0012_0089, 1, 0x40),
        )
        .await
        && r.status() == 0
    {
        let fid = r.file_id();
        let data = before.read(fid, 0, 65_536).await;
        assert_eq!(
            data.read_data(),
            text.as_bytes(),
            "two versions in one session"
        );
    }
    let mut after = smb_session(&node, &account, &share).await;
    let (status, read) = after.read_file(&smb_path(&path)).await;
    assert_eq!((status, read.as_slice()), (0, changed.as_bytes()));
    node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_world_share_holds_its_own_tree() {
    let world = generate(7, true);
    let picked = pick(&world);
    let lab = Lab::new();
    // One root for every tree of the host, shares and homes alike.
    let mut value: Value =
        serde_json::from_slice(&persona(&world, &picked, lab.fleet.persona)).expect("persona");
    let trees = format!("world:{}/file_trees/", world.meta.id);
    let roots = value["content_roots"].as_array_mut().expect("roots");
    roots.retain(|r| !r["source"].as_str().is_some_and(|s| s.starts_with(&trees)));
    roots.push(json!({ "name": "trees", "source": format!("{trees}*") }));
    let smb_only = surfaces()
        .into_iter()
        .filter(|s| s.protocol == "smb")
        .collect();
    lab.publish(
        1,
        smb_only,
        &serde_json::to_vec(&value).expect("json"),
        &canonical(&world),
    );
    let node = lab.start(lab.config(&[])).await;
    assert_eq!(
        lab.report().failed,
        vec![],
        "{}",
        lab.check(lab.config(&[])).await
    );

    let shares: Vec<&FileTree> = world
        .content
        .file_trees
        .iter()
        .filter(|t| t.host == picked.host.id && t.kind == TreeKind::Share)
        // The persona's own shares of these names keep their own content.
        .filter(|t| !["Public", "Finance"].contains(&t.name.as_str()))
        .collect();
    assert!(shares.len() > 2, "{shares:?}");
    for tree in shares {
        let mut session = smb_session(&node, &picked.person.account, &tree.name).await;
        let listed: BTreeSet<String> = session
            .list("")
            .await
            .into_iter()
            .filter(|n| n != "." && n != "..")
            .collect();
        assert_eq!(listed, top_level(tree), "share {}", tree.name);
    }
    node.shutdown().await;
}

/// Name → owner and group of a long listing (`mode links owner group size date... name`).
fn owners(listing: &[u8]) -> BTreeMap<String, (String, String)> {
    String::from_utf8_lossy(listing)
        .lines()
        .filter_map(|l| {
            let columns: Vec<&str> = l.split_whitespace().collect();
            let name = l.rsplit(' ').next()?;
            (columns.len() > 7).then(|| {
                (
                    name.to_owned(),
                    (columns[2].to_owned(), columns[3].to_owned()),
                )
            })
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn listings_name_the_same_owners_and_every_account_has_a_home() {
    let world = generate(7, true);
    let picked = pick(&world);
    let lab = Lab::new();
    // An account the world has no files for.
    let mut value: Value =
        serde_json::from_slice(&persona(&world, &picked, lab.fleet.persona)).expect("persona");
    value["accounts"]
        .as_array_mut()
        .expect("accounts")
        .push(json!({
            "username": "nofiles",
            "password": PASSWORD,
            "role": "user",
            "honey": true,
            "services": ["*"],
        }));
    lab.publish(
        1,
        surfaces(),
        &serde_json::to_vec(&value).expect("json"),
        &canonical(&world),
    );
    let node = lab.start(lab.config(&[])).await;
    assert_eq!(
        lab.report().failed,
        vec![],
        "{}",
        lab.check(lab.config(&[])).await
    );

    // FTP chroots into the home directory: an empty one, not the root of the tree.
    let mut ftp = Ftp::tcp(addr(&node, FTP)).await;
    ftp.reply().await;
    assert_eq!(ftp.login("nofiles", PASSWORD).await.code, 230);
    let (names, _, done) = passive_read(&mut ftp, "NLST /").await;
    assert_eq!(done.code, 226);
    assert_eq!(lines(&names), BTreeSet::new());
    // What an account makes is its own, not the descriptor's `new_entries` owner's.
    let (_, done) = passive_write(&mut ftp, "STOR probe.txt", b"x\n").await;
    assert_eq!(done.code, 226, "{done:?}");
    assert_eq!(ftp.cmd("MKD made").await.code, 257);
    let (listing, _, done) = passive_read(&mut ftp, "LIST /").await;
    assert_eq!(done.code, 226);
    let made = owners(&listing);
    for name in ["probe.txt", "made"] {
        assert_eq!(
            made.get(name).map(|(owner, _)| owner.as_str()),
            Some("nofiles"),
            "{}",
            String::from_utf8_lossy(&listing)
        );
    }

    // The directory that holds the note: its files have owners.
    let (share, note, _) = picked.text.clone();
    let share = match note.rsplit_once('/') {
        Some((directory, _)) => format!("{share}/{directory}"),
        None => share,
    };
    let mut ftp = Ftp::tcp(addr(&node, FTP)).await;
    ftp.reply().await;
    assert_eq!(ftp.login("anonymous", "x@y").await.code, 230);
    let (listing, _, done) = passive_read(&mut ftp, &format!("LIST /{share}")).await;
    assert_eq!(done.code, 226);
    let over_ftp = owners(&listing);
    assert!(
        over_ftp.values().any(|(owner, _)| owner != "root"),
        "{over_ftp:?}"
    );

    if let Some(ssh) = OpenSsh::find() {
        let port = addr(&node, SSH_PORT).port();
        let out = ssh_bytes(&ssh, port, "nofiles", "cd; pwd; echo x > probe; ls").await;
        assert_eq!(String::from_utf8_lossy(&out), "/home/nofiles\nprobe\n");
        let out = ssh_bytes(
            &ssh,
            port,
            &picked.person.account,
            &format!("ls -l \"/srv/ftp/{share}\""),
        )
        .await;
        let over_ssh = owners(&out);
        assert!(!over_ssh.is_empty(), "{}", String::from_utf8_lossy(&out));
        assert_eq!(over_ssh, over_ftp, "owner and group of the same files");
    } else {
        eprintln!("SKIPPED: the SSH half of the owners test: no OpenSSH client on PATH");
    }
    node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_whole_world_is_served_to_many_sessions_without_copying_it() {
    let world = generate(7, true);
    let picked = pick(&world);
    let lab = Lab::new();
    // The persona as the control plane derives it: every content root of the host.
    let mut value: Value =
        serde_json::from_slice(&persona(&world, &picked, lab.fleet.persona)).expect("persona");
    let derived = rsh_world::derive_persona(&world, &picked.host.id).expect("persona");
    let mut roots = serde_json::to_value(&derived.content_roots).expect("json");
    // The derived persona names the trees; the shell states and the log are added.
    roots.as_array_mut().expect("roots").extend(
        value["content_roots"]
            .as_array()
            .expect("roots")
            .iter()
            .filter(|r| matches!(r["name"].as_str(), Some("shell" | "log-auth")))
            .cloned(),
    );
    value["content_roots"] = roots;
    let trees: Vec<&FileTree> = world
        .content
        .file_trees
        .iter()
        // Web roots are not mounted by this descriptor.
        .filter(|t| t.host == picked.host.id && t.kind != TreeKind::WebRoot)
        .collect();
    let bytes: u64 = trees
        .iter()
        .flat_map(|t| &t.entries)
        .filter(|e| e.kind == EntryKind::File)
        .map(|e| e.size)
        .sum();
    // What a session's copy may hold of its own (the fixture's `load.max_bytes`).
    const COPY: u64 = 1 << 20;
    assert!(bytes > 32 * COPY, "the world is far larger: {bytes}");
    let largest = trees
        .iter()
        .filter(|t| t.kind == TreeKind::Share)
        .flat_map(|t| t.entries.iter().map(move |e| (*t, e)))
        .filter(|(_, e)| e.text.is_none() && e.size <= 16 << 20)
        .filter(|(t, e)| plain_name(&t.name) && plain_name(&e.path))
        .max_by_key(|(_, e)| e.size)
        .expect("a large file");
    assert!(largest.1.size > COPY, "{}", largest.1.size);
    let ssh_only = surfaces()
        .into_iter()
        .filter(|s| s.protocol == "ssh")
        .collect();
    lab.publish(
        1,
        ssh_only,
        &serde_json::to_vec(&value).expect("json"),
        &canonical(&world),
    );
    let Some(ssh) = OpenSsh::find() else {
        eprintln!("SKIPPED: the many-sessions world test: no OpenSSH client on PATH");
        return;
    };
    let node = lab.start(lab.config(&[])).await;
    assert_eq!(
        lab.report().failed,
        vec![],
        "{}",
        lab.check(lab.config(&[])).await
    );

    let port = addr(&node, SSH_PORT).port();
    let files = trees
        .iter()
        .flat_map(|t| &t.entries)
        .filter(|e| e.kind == EntryKind::File)
        .count();
    let command = format!(
        "ls -lAR /srv/ftp /home | grep -c '^-'; wc -c < \"/srv/ftp/{}/{}\"",
        largest.0.name, largest.1.path
    );
    let session = || ssh_bytes(&ssh, port, &picked.person.account, &command);
    let (a, b, c, d) = tokio::join!(session(), session(), session(), session());
    for out in [a, b, c, d] {
        let out = String::from_utf8_lossy(&out).into_owned();
        let mut numbers = out.split_whitespace().map(|n| n.parse::<u64>().expect("n"));
        let found = usize::try_from(numbers.next().expect("count")).expect("count");
        assert!(found >= files, "{found} of {files} files");
        assert_eq!(numbers.next(), Some(largest.1.size), "{out}");
    }
    let partly = lab
        .published_events()
        .iter()
        .filter(|e| e.to_string().contains("world_partly_loaded"))
        .count();
    assert_eq!(partly, 0, "every session holds the whole tree");
    node.shutdown().await;
}

/// World files are far larger than what an actor may write (`quota.max_file_size` of the
/// fixture, 256 KiB). Moving them is not writing them: the next session finds them where
/// they were moved to, with their bytes; and a copy that could not be saved never costs the
/// original.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn moved_world_files_are_still_there_in_the_next_session() {
    const QUOTA: u64 = 256 << 10;
    let world = generate(7, true);
    let picked = pick(&world);
    let lab = Lab::new();
    let ssh_only = surfaces()
        .into_iter()
        .filter(|s| s.protocol == "ssh")
        .collect();
    lab.publish(
        1,
        ssh_only,
        &persona(&world, &picked, lab.fleet.persona),
        &canonical(&world),
    );
    let Some(ssh) = OpenSsh::find() else {
        eprintln!("SKIPPED: the moved world files test: no OpenSSH client on PATH");
        return;
    };
    let node = lab.start(lab.config(&[])).await;
    assert_eq!(
        lab.report().failed,
        vec![],
        "{}",
        lab.check(lab.config(&[])).await
    );
    let port = addr(&node, SSH_PORT).port();
    let account = picked.person.account.clone();

    // Files of the home too large to be written back: one in a directory of its own (the
    // directory is moved, then the file out of it) and one more.
    let mut large: Vec<(&str, &str, u64)> = picked
        .home
        .entries
        .iter()
        .filter(|e| e.kind == EntryKind::File && e.text.is_none())
        .filter(|e| e.size > QUOTA && plain_name(&e.path))
        .filter_map(|e| {
            let (dir, name) = e.path.split_once('/')?;
            (!name.contains('/')).then_some((dir, name, e.size))
        })
        .collect();
    large.sort_by_key(|(_, _, size)| *size);
    // The one that is copied still has to fit the session's copy (`load.max_bytes`, 1 MiB).
    let (other_dir, other, other_size) = *large.first().expect("a large file");
    assert!(other_size < 900 << 10, "{large:?}");
    let (dir, name, size) = *large
        .last()
        .expect("a large file in a directory of the home");
    assert_ne!(
        (dir, name),
        (other_dir, other),
        "two large files: {large:?}"
    );
    let siblings: BTreeSet<String> = picked
        .home
        .entries
        .iter()
        .filter_map(|e| e.path.strip_prefix(&format!("{dir}/")))
        .filter(|n| !n.contains('/') && *n != name)
        .map(str::to_owned)
        .collect();

    let before = ssh_bytes(
        &ssh,
        port,
        &account,
        &format!("md5sum \"$HOME/{dir}/{name}\" \"$HOME/{other_dir}/{other}\""),
    )
    .await;
    let before: Vec<String> = String::from_utf8_lossy(&before)
        .lines()
        .map(|l| l.split_whitespace().next().unwrap_or_default().to_owned())
        .collect();
    assert_eq!(before.len(), 2, "{before:?}");

    // A directory moved, a large file moved out of it, another copied and then removed (the
    // copy is larger than the quota, so it cannot be kept).
    let moved = format!(
        "cd; mv \"{dir}\" docs && mv \"docs/{name}\" /tmp/moved.bin && \
         cp \"$HOME/{other_dir_now}/{other}\" /tmp/copy.bin && \
         rm \"$HOME/{other_dir_now}/{other}\"; echo $?",
        other_dir_now = if other_dir == dir { "docs" } else { other_dir },
    );
    let out = ssh_bytes(&ssh, port, &account, &moved).await;
    assert_eq!(String::from_utf8_lossy(&out), "0\n");

    let other_dir_now = if other_dir == dir { "docs" } else { other_dir };
    let after = ssh_bytes(
        &ssh,
        port,
        &account,
        &format!(
            "cd; md5sum /tmp/moved.bin \"$HOME/{other_dir_now}/{other}\"; wc -c < /tmp/moved.bin; \
             wc -c < \"$HOME/{other_dir_now}/{other}\"; test -e \"{dir}\"; echo $?; ls docs"
        ),
    )
    .await;
    let after = String::from_utf8_lossy(&after).into_owned();
    let lines: Vec<&str> = after.lines().collect();
    assert!(lines.len() >= 5, "{after}");
    assert!(lines[0].starts_with(&before[0]), "{after}");
    assert!(lines[1].starts_with(&before[1]), "{after}");
    assert_eq!(lines[2].trim().parse(), Ok(size), "{after}");
    assert_eq!(lines[3].trim().parse(), Ok(other_size), "{after}");
    assert_eq!(lines[4], "1", "the old directory is gone: {after}");
    let listed: BTreeSet<String> = lines[5..].iter().map(|l| (*l).to_owned()).collect();
    let mut expected = siblings.clone();
    if other_dir == dir {
        expected.insert(other.to_owned());
    }
    assert_eq!(listed, expected, "{after}");

    // Moves lose nothing, so only the copy that could not be saved is reported.
    let events: Vec<String> = lab
        .published_events()
        .iter()
        .map(Value::to_string)
        .filter(|e| e.contains("world_partly_"))
        .collect();
    assert_eq!(events.len(), 1, "{events:?}");
    assert!(events[0].contains("copy.bin"), "{events:?}");
    node.shutdown().await;
}
