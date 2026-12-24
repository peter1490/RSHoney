//! The persona options beyond the basic command set: wildcard listings, per-argument replies,
//! `STAT` during a transfer, `SITE CHMOD` and `SITE CPFR`/`CPTO`, per-command delays, `STOU`
//! naming, foreign passive peers, the transfer modes and representations of RFC 959 and
//! `LANG`. Real loopback TCP data connections, in-memory control.
//!
//! Every value here is invented (the illustrative Kestrel persona plus the rules set by each
//! test); nothing describes a real server.

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use rsh_base::CapturedSecret;
use rsh_proto_ftp::{
    DelayRange, EbcdicNewline, EbcdicType, FsSeed, FtpEventKind, FtpPersona, FtpServices,
    GlobRules, LangReplies, MemoryFs, OverlayLimits, OverlayRegistry, Reply, SiteChmod, SiteCopy,
    StouNaming, UnixIdentity,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn reply(code: u16, text: &str) -> Reply {
    serde_yaml_ng::from_str(&format!("{{ code: {code}, text: \"{text}\" }}")).expect("reply")
}

fn persona_with(f: impl FnOnce(&mut FtpPersona)) -> Arc<FtpPersona> {
    let mut p = persona("kestrel");
    f(&mut p);
    p.validate().expect("modified persona validates");
    Arc::new(p)
}

type Ctl = Client<tokio::io::DuplexStream>;

/// A logged-in session as alice over the given services.
async fn login(persona: Arc<FtpPersona>, svc: FtpServices) -> (Ctl, Task) {
    let (mut c, task) = start(persona, svc, loopback_conn(), env());
    c.reply().await;
    login_alice(&mut c).await;
    (c, task)
}

async fn alice(persona: Arc<FtpPersona>) -> (Ctl, Task, Probes) {
    let (svc, probes) = services("kestrel");
    let (c, task) = login(persona, svc).await;
    (c, task, probes)
}

async fn anonymous(persona: Arc<FtpPersona>) -> (Ctl, Task, Probes) {
    let (svc, probes) = services("kestrel");
    let (mut c, task) = start(persona, svc, loopback_conn(), env());
    c.reply().await;
    c.cmd("USER anonymous").await;
    assert!(c.cmd("PASS guest@").await.starts_with("230 "));
    (c, task, probes)
}

/// Runs a listing command and returns (preliminary reply, data, completion reply). A refusal
/// comes back as the first element with no data.
async fn listing(c: &mut Ctl, command: &str) -> (String, String, String) {
    let port = epsv_port(&c.cmd("EPSV").await);
    let data = data_connect(port).await;
    let first = c.cmd(command).await;
    if !first.starts_with('1') {
        return (first, String::new(), String::new());
    }
    let body = String::from_utf8(read_all(data).await).expect("listing is text");
    let last = c.reply().await;
    (first, body, last)
}

async fn download(c: &mut Ctl, path: &str) -> Vec<u8> {
    assert!(c.cmd("TYPE I").await.starts_with("200 "));
    let port = epsv_port(&c.cmd("EPSV").await);
    let data = data_connect(port).await;
    let first = c.cmd(&format!("RETR {path}")).await;
    assert!(first.starts_with("150 "), "RETR {path}: {first}");
    let body = read_all(data).await;
    assert!(c.reply().await.starts_with("226 "));
    body
}

async fn upload(c: &mut Ctl, command: &str, content: &[u8]) -> (String, String) {
    let port = epsv_port(&c.cmd("EPSV").await);
    let mut data = data_connect(port).await;
    let first = c.cmd(command).await;
    if !first.starts_with('1') {
        return (first, String::new());
    }
    data.write_all(content).await.expect("data write");
    data.shutdown().await.expect("data shutdown");
    (first, c.reply().await)
}

/// A tree with entries the unix identity of alice cannot read, inside alice's home.
const GUARDED: &str = r#"
defaults: { owner: root, group: root, uid: 0, gid: 0, dir_mode: "0755", file_mode: "0644",
            mtime: "2025-11-20T10:15:00Z" }
entries:
  - { path: /home/alice, type: dir, owner: alice, group: users, uid: 1001, gid: 100 }
  - { path: /home/alice/mine.txt, content: "mine\n", owner: alice, uid: 1001, gid: 100 }
  - { path: /home/alice/secret.txt, content: "secret\n", mode: "0600" }
  - { path: /home/alice/theirs.txt, content: "theirs\n", mode: "0666" }
  - { path: /home/alice/vault, type: dir, mode: "0711" }
  - { path: /home/alice/vault/key.pem, content: "k\n" }
  - { path: /home/alice/drop, type: dir, mode: "0777" }
"#;

async fn guarded(persona: Arc<FtpPersona>) -> (Ctl, Task) {
    let seed: FsSeed = serde_yaml_ng::from_str(GUARDED).expect("seed");
    let base = Arc::new(MemoryFs::from_seed(&seed).expect("seed builds"));
    let overlays = Arc::new(OverlayRegistry::new(
        base.clone(),
        OverlayLimits::default(),
        4,
    ));
    let ids = BTreeMap::from([(
        "alice".to_owned(),
        UnixIdentity {
            uid: 1001,
            gid: 100,
            groups: Vec::new(),
        },
    )]);
    let svc = FtpServices::new(base)
        .with_overlays(overlays)
        .with_auth_policy(Arc::new(TestAuth))
        .with_data_channels(Arc::new(TcpPassive))
        .with_unix_identities(ids);
    login(persona, svc).await
}

// ---------------------------------------------------------------------------------------------
// Wildcard operands
// ---------------------------------------------------------------------------------------------

fn glob(braces: bool, expand_directories: bool, no_match: Option<Reply>) -> Arc<FtpPersona> {
    persona_with(|p| {
        p.listing.glob = Some(GlobRules {
            braces,
            expand_directories,
            no_match,
            brackets: false,
            dot_files_need_dot: false,
            directories: false,
            nlst_no_match: None,
            nlst_dot_patterns: false,
            backslash_escapes: false,
            nlst_reverse_order: false,
        });
    })
}

#[tokio::test]
async fn glob_selects_entries_and_keeps_the_typed_directory() {
    let (mut c, _t, _p) = anonymous(glob(false, false, None)).await;
    let (first, body, last) = listing(&mut c, "NLST pub/*.bin").await;
    assert!(first.starts_with("150 "), "{first}");
    assert_eq!(body, "pub/firmware.bin\r\n");
    assert!(last.starts_with("226 "));
    let (_, body, _) = listing(&mut c, "NLST /pub/*.??o").await;
    assert_eq!(body, "/pub/big.iso\r\n");
    let (_, body, _) = listing(&mut c, "LIST pub/r*").await;
    assert_eq!(
        body,
        "-rw-r--r--   1 ftp      ftp            37 Nov 20 10:15 pub/readme.txt\r\n"
    );
    // Hidden entries stay hidden unless -a is given.
    let (_, body, _) = listing(&mut c, "NLST pub/.*").await;
    assert_eq!(body, "");
    let (_, body, _) = listing(&mut c, "NLST -a pub/.*").await;
    assert_eq!(body, "pub/.listing-cache\r\n");
}

#[tokio::test]
async fn glob_braces_only_when_the_persona_says_so() {
    let (mut c, _t, _p) = anonymous(glob(true, false, None)).await;
    let (_, body, _) = listing(&mut c, "NLST pub/{big,read}*").await;
    assert_eq!(body, "pub/big.iso\r\npub/readme.txt\r\n");
    let (mut c, _t, _p) = anonymous(glob(false, false, None)).await;
    let (_, body, _) = listing(&mut c, "NLST pub/{big,read}*").await;
    assert_eq!(body, "");
}

#[tokio::test]
async fn glob_expands_matching_directories() {
    let (mut c, _t, _p) = anonymous(glob(false, true, None)).await;
    let (_, body, _) = listing(&mut c, "NLST p*").await;
    assert_eq!(
        body,
        "pub/archive-2023.tar.gz\r\npub/big.iso\r\npub/firmware.bin\r\npub/latest\r\npub/readme.txt\r\n"
    );
    let (mut c, _t, _p) = anonymous(glob(false, false, None)).await;
    let (_, body, _) = listing(&mut c, "NLST p*").await;
    assert_eq!(body, "pub\r\n");
}

#[tokio::test]
async fn glob_without_a_match() {
    // Its own reply.
    let (mut c, _t, _p) = anonymous(glob(false, false, Some(reply(550, "nothing fits")))).await;
    let (first, body, _) = listing(&mut c, "LIST pub/*.doc").await;
    assert_eq!(first, "550 nothing fits\r\n");
    assert_eq!(body, "");
    // Without one, the reply of a missing path.
    let mut p = (*glob(false, false, None)).clone();
    p.listing.missing = Some(reply(550, "no such entry"));
    let (mut c, _t, _p) = anonymous(Arc::new(p)).await;
    let (first, _, _) = listing(&mut c, "NLST pub/*.doc").await;
    assert_eq!(first, "550 no such entry\r\n");
    // Without either, an empty listing.
    let (mut c, _t, _p) = anonymous(glob(false, false, None)).await;
    let (first, body, last) = listing(&mut c, "LIST nowhere/*").await;
    assert!(first.starts_with("150 "));
    assert_eq!(body, "");
    assert!(last.starts_with("226 "));
}

#[tokio::test]
async fn glob_is_off_by_default() {
    let (mut c, _t, _p) = anonymous(persona_with(|p| {
        p.listing.missing = Some(reply(550, "no such entry"));
    }))
    .await;
    let (first, _, _) = listing(&mut c, "NLST pub/*.bin").await;
    assert_eq!(first, "550 no such entry\r\n");
}

#[tokio::test]
async fn glob_output_is_bounded_by_the_listing_limit() {
    // `*` expands every directory: all of them together stay within the limit.
    let mut p = (*glob(false, true, None)).clone();
    p.limits.max_listing_entries = 4;
    let seed = "defaults: { owner: ftp, group: ftp, uid: 1, gid: 1, dir_mode: \"0755\", file_mode: \"0644\", mtime: \"2025-11-20T10:15:00Z\" }\nentries:\n".to_owned()
        + &["a", "b", "c"]
            .iter()
            .flat_map(|d| (1..=3).map(move |i| format!("  - {{ path: /srv/ftp/{d}/{i}, content: x }}\n")))
            .collect::<String>();
    let seed: FsSeed = serde_yaml_ng::from_str(&seed).expect("seed");
    let svc = FtpServices::new(Arc::new(MemoryFs::from_seed(&seed).expect("seed builds")))
        .with_auth_policy(Arc::new(TestAuth))
        .with_data_channels(Arc::new(TcpPassive));
    let (mut c, _t) = start(Arc::new(p), svc, loopback_conn(), env());
    c.reply().await;
    c.cmd("USER anonymous").await;
    c.cmd("PASS guest@").await;
    let (_, body, _) = listing(&mut c, "NLST *").await;
    assert_eq!(body, "a/1\r\na/2\r\na/3\r\nb/1\r\n");
    let (_, body, _) = listing(&mut c, "LIST *").await;
    assert_eq!(body.lines().count(), 4, "{body}");
}

#[tokio::test]
async fn unix_permissions_hide_unreadable_directories_from_listings() {
    let mut p = (*glob(false, true, Some(reply(550, "nothing fits")))).clone();
    p.unix_permissions = true;
    p.listing.missing = Some(reply(550, "no such entry"));
    let (mut c, _t) = guarded(Arc::new(p)).await;
    // The vault grants search but not read permission: its names must not show.
    let (first, body, _) = listing(&mut c, "NLST vault/*").await;
    assert_eq!(first, "550 nothing fits\r\n", "{body}");
    let (first, body, _) = listing(&mut c, "NLST vault").await;
    assert_eq!(first, "550 no such entry\r\n", "{body}");
    let (first, body, _) = listing(&mut c, "LIST vault").await;
    assert_eq!(first, "550 no such entry\r\n", "{body}");
    // Expanding a match does not read it either.
    let (_, body, _) = listing(&mut c, "NLST v*").await;
    assert_eq!(body, "");
    let (first, body, _) = listing(&mut c, "LIST -d vault").await;
    assert!(first.starts_with("150 "), "{first}");
    assert!(body.starts_with("drwx--x--x "), "{body}");
    // A file inside can still be fetched by name.
    assert_eq!(download(&mut c, "vault/key.pem").await, b"k\n");
}

// ---------------------------------------------------------------------------------------------
// Per-argument replies
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn type_mode_and_stru_values_give_their_own_replies() {
    let p = persona_with(|p| {
        p.commands.type_.values = BTreeMap::from([
            ("E".to_owned(), reply(504, "no EBCDIC")),
            ("L 7".to_owned(), reply(504, "no seven")),
        ]);
        let mode = p.commands.mode.as_mut().expect("mode");
        mode.values = BTreeMap::from([("B".to_owned(), reply(504, "no blocks"))]);
        let stru = p.commands.stru.as_mut().expect("stru");
        stru.values = BTreeMap::from([("R".to_owned(), reply(504, "no records"))]);
    });
    let (mut c, _t, _p) = anonymous(p).await;
    assert_eq!(c.cmd("TYPE I").await, "200 Kestrel: type I\r\n");
    assert_eq!(c.cmd("TYPE e").await, "504 no EBCDIC\r\n");
    assert_eq!(c.cmd("TYPE  L   7").await, "504 no seven\r\n");
    assert_eq!(c.cmd("TYPE Q").await, "504 Kestrel: type unknown\r\n");
    assert_eq!(c.cmd("MODE b").await, "504 no blocks\r\n");
    assert_eq!(c.cmd("MODE C").await, "504 Kestrel: stream mode only\r\n");
    assert_eq!(c.cmd("STRU r").await, "504 no records\r\n");
    assert_eq!(c.cmd("STRU F").await, "200 Kestrel: structure F\r\n");
    // The refused TYPE E left the representation binary.
    let port = epsv_port(&c.cmd("EPSV").await);
    let data = data_connect(port).await;
    assert_eq!(
        c.cmd("RETR pub/readme.txt").await,
        "150 Kestrel: sending readme.txt (37 bytes)\r\n"
    );
    assert_eq!(
        read_all(data).await,
        b"Kestrel public area.\nNothing to see.\n"
    );
}

// ---------------------------------------------------------------------------------------------
// STAT during a transfer
// ---------------------------------------------------------------------------------------------

fn stat_during() -> Arc<FtpPersona> {
    persona_with(|p| {
        let stat = p.commands.stat.as_mut().expect("stat");
        stat.during_transfer = Some(reply(213, "{bytes} bytes so far"));
    })
}

fn commands_of(kinds: &[FtpEventKind]) -> Vec<(String, Vec<u16>)> {
    kinds
        .iter()
        .filter_map(|k| match k {
            FtpEventKind::Command { verb, replies, .. } => Some((verb.clone(), replies.clone())),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn stat_during_an_upload_reports_the_bytes_moved() {
    let (mut c, _t, probes) = anonymous(stat_during()).await;
    let port = epsv_port(&c.cmd("EPSV").await);
    let mut data = data_connect(port).await;
    assert_eq!(
        c.cmd("STOR incoming/a.bin").await,
        "150 Kestrel: go ahead\r\n"
    );
    data.write_all(&[7; 1000]).await.expect("write");
    // The reply follows the bytes the server has read by then; wait until it saw all of them.
    let mut seen = String::new();
    for _ in 0..50 {
        seen = c.cmd("STAT").await;
        if seen == "213 1000 bytes so far\r\n" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(seen, "213 1000 bytes so far\r\n");
    data.write_all(&[8; 500]).await.expect("write");
    data.shutdown().await.expect("shutdown");
    assert_eq!(c.reply().await, "226 Kestrel: stored 1500 bytes\r\n");
    // The session goes on, and STAT outside a transfer is the ordinary one.
    assert!(c.cmd("STAT").await.starts_with("211-Kestrel status:"));
    c.cmd("QUIT").await;
    let commands = commands_of(&probes.kinds());
    let stor = commands
        .iter()
        .position(|(v, _)| v == "STOR")
        .expect("STOR recorded");
    assert_eq!(commands[stor].1, vec![150, 226]);
    let during: Vec<_> = commands
        .iter()
        .skip(stor + 1)
        .take_while(|(v, r)| v == "STAT" && r == &vec![213])
        .collect();
    assert!(!during.is_empty(), "{commands:?}");
}

#[tokio::test]
async fn stat_is_answered_during_a_transfer_that_does_not_watch_for_abor() {
    let persona = persona_with(|p| {
        p.transfer.watch_abor = false;
        let stat = p.commands.stat.as_mut().expect("stat");
        stat.during_transfer = Some(reply(213, "{bytes} bytes so far"));
    });
    let (mut c, _t, probes) = anonymous(persona).await;
    let port = epsv_port(&c.cmd("EPSV").await);
    let mut data = data_connect(port).await;
    assert_eq!(
        c.cmd("STOR incoming/a.bin").await,
        "150 Kestrel: go ahead\r\n"
    );
    data.write_all(&[7; 100]).await.expect("write");
    assert!(c.cmd("STAT").await.starts_with("213 "));
    // ABOR is not watched: it is served, like any command, after the transfer.
    c.send(b"ABOR\r\n").await;
    data.write_all(&[8; 50]).await.expect("write");
    data.shutdown().await.expect("shutdown");
    assert_eq!(c.reply().await, "226 Kestrel: stored 150 bytes\r\n");
    assert!(c.reply().await.starts_with('2'), "the ABOR reply");
    c.cmd("QUIT").await;
    let commands = commands_of(&probes.kinds());
    let verbs: Vec<&str> = commands.iter().map(|(v, _)| v.as_str()).collect();
    let abor = verbs.iter().position(|v| *v == "ABOR").expect("ABOR");
    let stor = verbs.iter().position(|v| *v == "STOR").expect("STOR");
    assert!(stor < abor, "{verbs:?}");
}

#[tokio::test]
async fn stat_pipelined_behind_a_download_is_answered_during_it() {
    let (mut c, _t, _p) = anonymous(stat_during()).await;
    c.cmd("TYPE I").await;
    let port = epsv_port(&c.cmd("EPSV").await);
    let data = data_connect(port).await;
    // big.iso is 64 MiB: the client does not read it yet, so the transfer cannot finish.
    c.send(b"RETR /pub/big.iso\r\nSTAT\r\n").await;
    assert_eq!(
        c.reply().await,
        "150 Kestrel: sending big.iso (67108864 bytes)\r\n"
    );
    let status = c.reply().await;
    assert!(status.starts_with("213 "), "{status}");
    assert!(status.ends_with(" bytes so far\r\n"), "{status}");
    let body = read_all(data).await;
    assert_eq!(body.len(), 67_108_864);
    assert_eq!(c.reply().await, "226 Kestrel: sent 67108864 bytes\r\n");
}

#[tokio::test]
async fn stat_waits_for_the_end_without_the_rule_and_with_an_argument() {
    for (p, command) in [
        (kestrel(), "STAT\r\n"),
        (stat_during(), "STAT /pub/readme.txt\r\n"),
    ] {
        let (mut c, _t, _p) = anonymous(p).await;
        let port = epsv_port(&c.cmd("EPSV").await);
        let mut data = data_connect(port).await;
        assert_eq!(
            c.cmd("STOR incoming/a.bin").await,
            "150 Kestrel: go ahead\r\n"
        );
        c.send(command.as_bytes()).await;
        data.write_all(b"abc").await.expect("write");
        data.shutdown().await.expect("shutdown");
        assert_eq!(c.reply().await, "226 Kestrel: stored 3 bytes\r\n");
        let after = c.reply().await;
        assert!(
            after.starts_with("211-") || after.starts_with("213-"),
            "{after}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// SITE CHMOD
// ---------------------------------------------------------------------------------------------

fn chmod_persona(unix: bool) -> Arc<FtpPersona> {
    persona_with(|p| {
        p.unix_permissions = unix;
        let site = p.commands.site.as_mut().expect("site");
        site.commands.remove("CHMOD");
        site.chmod = Some(SiteChmod {
            ok: reply(200, "mode of {path} is now {arg}"),
            fail: reply(550, "cannot change {path}"),
            bad_argument: reply(501, "want: mode path"),
            lenient_mode: false,
            mode_mask: None,
            missing_path: None,
            denied: None,
            symbolic: false,
        });
    })
}

#[tokio::test]
async fn site_chmod_changes_the_mode_seen_in_listings() {
    let (mut c, _t, probes) = alice(chmod_persona(false)).await;
    assert_eq!(
        c.cmd("SITE CHMOD 640 notes.txt").await,
        "200 mode of /notes.txt is now 640\r\n"
    );
    let (_, body, _) = listing(&mut c, "LIST notes.txt").await;
    assert!(body.starts_with("-rw-r----- "), "{body}");
    assert_eq!(
        c.cmd("site chmod 1777 projects").await,
        "200 mode of /projects is now 1777\r\n"
    );
    let (_, body, _) = listing(&mut c, "LIST -d projects").await;
    assert!(body.starts_with("drwxrwxrwt "), "{body}");
    assert!(probes.kinds().iter().any(|k| matches!(
        k,
        FtpEventKind::FsChange { path, to: Some(to), error: None, .. }
            if path == "/home/alice/notes.txt" && to == "640"
    )));
}

#[tokio::test]
async fn site_chmod_argument_errors_and_refusals() {
    let (mut c, _t, _p) = alice(chmod_persona(false)).await;
    for bad in [
        "SITE CHMOD",
        "SITE CHMOD 644",
        "SITE CHMOD 888 notes.txt",
        "SITE CHMOD u+x notes.txt",
        "SITE CHMOD 77777 notes.txt",
        "SITE CHMOD +644 notes.txt",
    ] {
        assert_eq!(c.cmd(bad).await, "501 want: mode path\r\n", "{bad}");
    }
    assert_eq!(
        c.cmd("SITE CHMOD 644 absent").await,
        "550 cannot change /absent\r\n"
    );
    // A session that may not write.
    let (mut c, _t, _p) = anonymous(chmod_persona(false)).await;
    assert_eq!(
        c.cmd("SITE CHMOD 777 pub/readme.txt").await,
        "550 cannot change /pub/readme.txt\r\n"
    );
}

#[tokio::test]
async fn unix_permissions_let_only_the_owner_change_a_mode() {
    let (mut c, _t) = guarded(chmod_persona(true)).await;
    assert_eq!(
        c.cmd("SITE CHMOD 600 mine.txt").await,
        "200 mode of /mine.txt is now 600\r\n"
    );
    assert_eq!(
        c.cmd("SITE CHMOD 644 secret.txt").await,
        "550 cannot change /secret.txt\r\n"
    );
    // World-writable is still not the owner's right.
    assert_eq!(
        c.cmd("SITE CHMOD 600 theirs.txt").await,
        "550 cannot change /theirs.txt\r\n"
    );
}

// ---------------------------------------------------------------------------------------------
// SITE CPFR / CPTO
// ---------------------------------------------------------------------------------------------

fn copy_persona(unix: bool, max_bytes: u64) -> Arc<FtpPersona> {
    persona_with(|p| {
        p.unix_permissions = unix;
        p.commands.rein = Some(reply(220, "start over"));
        let site = p.commands.site.as_mut().expect("site");
        site.copy = Some(SiteCopy {
            cpfr_ok: reply(350, "copying {path}"),
            cpfr_fail: reply(550, "no source"),
            cpto_ok: reply(250, "{size} bytes to {path}"),
            cpto_fail: reply(550, "copy failed"),
            cpto_without_cpfr: reply(503, "CPFR first"),
            max_bytes,
            cpfr_checks_read: true,
            first_cpfr_wins: false,
            directories: false,
            bare_cpfr: None,
            bare_cpto: None,
            merges_directories: false,
            copies_links: false,
            keeps_mode: false,
            invalid_sources: Vec::new(),
            skips_extra_spaces: false,
            directory_denied_reason: None,
            unreadable_directory_reason: None,
            bare_cpto_pending: None,
        });
    })
}

#[tokio::test]
async fn site_copy_copies_inside_the_virtual_filesystem() {
    let (mut c, _t, probes) = alice(copy_persona(false, 1 << 20)).await;
    assert_eq!(
        c.cmd("SITE CPFR notes.txt").await,
        "350 copying /notes.txt\r\n"
    );
    assert_eq!(
        c.cmd("SITE CPTO projects/copy.txt").await,
        "250 18 bytes to /projects/copy.txt\r\n"
    );
    assert_eq!(
        download(&mut c, "projects/copy.txt").await,
        b"line one\nline two\n"
    );
    // One CPFR serves one CPTO.
    assert_eq!(c.cmd("SITE CPTO again.txt").await, "503 CPFR first\r\n");
    // A copy onto itself keeps the content.
    assert!(c.cmd("SITE CPFR notes.txt").await.starts_with("350 "));
    assert!(c.cmd("SITE CPTO notes.txt").await.starts_with("250 "));
    assert_eq!(download(&mut c, "notes.txt").await, b"line one\nline two\n");
    assert!(probes.kinds().iter().any(|k| matches!(
        k,
        FtpEventKind::FsChange { path, to: Some(to), error: None, .. }
            if path == "/home/alice/notes.txt" && to == "/home/alice/projects/copy.txt"
    )));
}

#[tokio::test]
async fn site_copy_refusals() {
    let (mut c, _t, _p) = alice(copy_persona(false, 10)).await;
    assert_eq!(c.cmd("SITE CPFR absent").await, "550 no source\r\n");
    assert_eq!(c.cmd("SITE CPFR projects").await, "550 no source\r\n");
    assert_eq!(c.cmd("SITE CPFR").await, "550 no source\r\n");
    assert_eq!(c.cmd("SITE CPTO x").await, "503 CPFR first\r\n");
    // notes.txt has 18 bytes, more than the 10 allowed.
    assert!(c.cmd("SITE CPFR notes.txt").await.starts_with("350 "));
    assert_eq!(c.cmd("SITE CPTO x").await, "550 copy failed\r\n");
    let (mut c, _t, _p) = alice(copy_persona(false, 1 << 20)).await;
    assert!(c.cmd("SITE CPFR notes.txt").await.starts_with("350 "));
    assert_eq!(
        c.cmd("SITE CPTO missing/dir/x").await,
        "550 copy failed\r\n"
    );
    assert!(c.cmd("SITE CPFR notes.txt").await.starts_with("350 "));
    assert_eq!(c.cmd("SITE CPTO projects").await, "550 copy failed\r\n");
    // Anonymous may copy only into an upload directory.
    let (mut c, _t, _p) = anonymous(copy_persona(false, 1 << 20)).await;
    assert!(c.cmd("SITE CPFR pub/readme.txt").await.starts_with("350 "));
    assert_eq!(c.cmd("SITE CPTO pub/x").await, "550 copy failed\r\n");
    assert!(c.cmd("SITE CPFR pub/readme.txt").await.starts_with("350 "));
    assert!(c.cmd("SITE CPTO incoming/x").await.starts_with("250 "));
    // REIN forgets a pending source.
    assert!(c.cmd("SITE CPFR pub/readme.txt").await.starts_with("350 "));
    assert_eq!(c.cmd("REIN").await, "220 start over\r\n");
    c.cmd("USER anonymous").await;
    c.cmd("PASS guest@").await;
    assert_eq!(c.cmd("SITE CPTO incoming/y").await, "503 CPFR first\r\n");
}

#[tokio::test]
async fn unix_permissions_stop_copying_what_cannot_be_read() {
    let (mut c, _t) = guarded(copy_persona(true, 1 << 20)).await;
    assert_eq!(c.cmd("SITE CPFR secret.txt").await, "550 no source\r\n");
    assert_eq!(c.cmd("SITE CPTO drop/leak.txt").await, "503 CPFR first\r\n");
    assert!(c.cmd("SITE CPFR theirs.txt").await.starts_with("350 "));
    assert!(c.cmd("SITE CPTO drop/ok.txt").await.starts_with("250 "));
    assert_eq!(download(&mut c, "drop/ok.txt").await, b"theirs\n");
}

// ---------------------------------------------------------------------------------------------
// Per-command delays
// ---------------------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn command_delays_hold_the_named_commands_only() {
    let p = persona_with(|p| {
        p.command_delays = BTreeMap::from([(
            "PWD".to_owned(),
            DelayRange {
                min_ms: 2000,
                max_ms: 3000,
                draws: 0,
            },
        )]);
    });
    let (mut c, _t, _p) = alice(p).await;
    for command in ["PWD", "pwd", "XPWD"] {
        let before = tokio::time::Instant::now();
        assert!(c.cmd(command).await.starts_with("257 "));
        let took = before.elapsed();
        assert!(
            (Duration::from_millis(2000)..=Duration::from_millis(3010)).contains(&took),
            "{command}: {took:?}"
        );
    }
    let before = tokio::time::Instant::now();
    assert!(c.cmd("NOOP").await.starts_with("200 "));
    assert!(before.elapsed() < Duration::from_millis(50));
}

// ---------------------------------------------------------------------------------------------
// STOU naming
// ---------------------------------------------------------------------------------------------

fn stou_persona(use_argument: bool, max_tries: u32) -> Arc<FtpPersona> {
    persona_with(|p| {
        p.transfer.stou_naming = Some(StouNaming {
            use_argument,
            collision_suffix: ".{n}".to_owned(),
            max_tries,
            suffix_default: false,
        });
    })
}

#[tokio::test]
async fn stou_takes_the_argument_and_avoids_existing_names() {
    let (mut c, _t, probes) = alice(stou_persona(true, 3)).await;
    for (expected, content) in [
        ("report", b"one".as_slice()),
        ("report.1", b"two"),
        ("report.2", b"three"),
    ] {
        let (first, last) = upload(&mut c, "STOU report", content).await;
        assert_eq!(first, format!("150 FILE: {expected}\r\n"));
        assert_eq!(last, format!("226 Kestrel: stored as {expected}\r\n"));
    }
    // Three names were tried and all exist now.
    let (first, _) = upload(&mut c, "STOU report", b"four").await;
    assert_eq!(first, "553 Kestrel: cannot store there\r\n");
    assert_eq!(download(&mut c, "report").await, b"one");
    assert_eq!(download(&mut c, "report.2").await, b"three");
    assert!(probes.kinds().iter().any(|k| matches!(
        k,
        FtpEventKind::Upload { path, name_raw, .. }
            if path == "/home/alice/report.1" && name_raw == b"report.1"
    )));
    // The directory typed stays in the name shown and used.
    let (first, _) = upload(&mut c, "STOU projects/report", b"x").await;
    assert_eq!(first, "150 FILE: report\r\n");
    assert_eq!(download(&mut c, "projects/report").await, b"x");
    // Without an argument the template names the file.
    let (first, _) = upload(&mut c, "STOU", b"y").await;
    let name = first
        .strip_prefix("150 FILE: kst")
        .expect("generated name")
        .trim_end();
    assert_eq!(name.len(), 6);
    assert!(name.bytes().all(|b| b.is_ascii_digit()));
}

#[tokio::test]
async fn stou_ignores_the_argument_unless_told_otherwise() {
    let (mut c, _t, _p) = alice(stou_persona(false, 3)).await;
    let (first, _) = upload(&mut c, "STOU notes.txt", b"new").await;
    assert!(first.starts_with("150 FILE: kst"), "{first}");
    assert_eq!(download(&mut c, "notes.txt").await, b"line one\nline two\n");
}

// ---------------------------------------------------------------------------------------------
// Foreign connections to a passive port
// ---------------------------------------------------------------------------------------------

/// Connects to the passive port from 127.0.0.2 (Linux routes all of 127/8 to loopback).
async fn foreign_connect(port: u16) -> Option<tokio::net::TcpStream> {
    let socket = tokio::net::TcpSocket::new_v4().expect("socket");
    socket.bind("127.0.0.2:0".parse().expect("address")).ok()?;
    Some(
        socket
            .connect(format!("127.0.0.1:{port}").parse().expect("address"))
            .await
            .expect("connect"),
    )
}

fn foreign_persona(max: Option<u32>) -> Arc<FtpPersona> {
    persona_with(|p| {
        p.passive.foreign_peers = match max {
            Some(max) => serde_yaml_ng::from_str(&format!("{{ action: skip, max: {max} }}"))
                .expect("foreign_peers"),
            None => Default::default(),
        };
    })
}

#[tokio::test]
async fn foreign_peers_are_refused_by_default() {
    let (mut c, _t, probes) = alice(foreign_persona(None)).await;
    let port = epsv_port(&c.cmd("EPSV").await);
    let Some(_foreign) = foreign_connect(port).await else {
        eprintln!("skipping: 127.0.0.2 is not a loopback address here");
        return;
    };
    assert_eq!(
        c.cmd("NLST").await,
        "425 Kestrel: data connection from wrong host\r\n"
    );
    assert!(probes.kinds().iter().any(|k| matches!(
        k,
        FtpEventKind::DataConnection {
            outcome: rsh_proto_ftp::DataOutcome::BadPeer,
            ..
        }
    )));
}

#[tokio::test]
async fn skipped_foreign_peers_leave_the_port_to_the_client() {
    let (mut c, _t, _p) = alice(foreign_persona(Some(2))).await;
    let port = epsv_port(&c.cmd("EPSV").await);
    let Some(mut foreign) = foreign_connect(port).await else {
        eprintln!("skipping: 127.0.0.2 is not a loopback address here");
        return;
    };
    let data = data_connect(port).await;
    assert!(c.cmd("NLST").await.starts_with("150 "));
    assert_eq!(read_all(data).await, b"notes.txt\r\nprojects\r\n");
    assert!(c.reply().await.starts_with("226 "));
    // The foreign connection was closed without a byte.
    let mut got = Vec::new();
    let _ = foreign.read_to_end(&mut got).await;
    assert!(got.is_empty());
}

#[tokio::test]
async fn too_many_foreign_peers_fail_the_transfer() {
    let (mut c, _t, _p) = alice(foreign_persona(Some(1))).await;
    let port = epsv_port(&c.cmd("EPSV").await);
    let Some(_first) = foreign_connect(port).await else {
        eprintln!("skipping: 127.0.0.2 is not a loopback address here");
        return;
    };
    let _second = foreign_connect(port).await;
    assert_eq!(
        c.cmd("NLST").await,
        "425 Kestrel: data connection from wrong host\r\n"
    );
}

/// A persona offering everything RFC 959 and RFC 2640 add to the plain stream of a file.
fn representations() -> Arc<FtpPersona> {
    persona_with(|p| {
        assert!(p.commands.mode.is_some() && p.commands.stru.is_some());
        p.commands.mode_block = Some(reply(200, "block mode"));
        p.commands.mode_compressed = Some(reply(200, "compressed mode"));
        p.commands.stru_record = Some(reply(200, "record structure"));
        p.commands.rein = Some(reply(220, "start again"));
        p.commands.type_ebcdic = Some(EbcdicType {
            reply: reply(200, "ebcdic"),
            newline: EbcdicNewline::Nl,
        });
        p.commands.lang = Some(LangReplies {
            languages: vec!["en".to_owned(), "fr-FR".to_owned()],
            ok: reply(200, "language {arg}"),
            unsupported: reply(504, "no {arg}"),
        });
    })
}

/// The bytes a download command puts on the data connection.
async fn raw(c: &mut Ctl, command: &str) -> Vec<u8> {
    let port = epsv_port(&c.cmd("EPSV").await);
    let data = data_connect(port).await;
    let first = c.cmd(command).await;
    assert!(first.starts_with("150 "), "{command}: {first}");
    let body = read_all(data).await;
    assert!(c.reply().await.starts_with("226 "), "{command}");
    body
}

async fn stored(c: &mut Ctl, command: &str, wire: &[u8]) {
    let (_, done) = upload(c, command, wire).await;
    assert!(done.starts_with("226 "), "{command}: {done}");
}

#[tokio::test]
async fn block_and_compressed_modes_frame_both_directions() {
    let (mut c, _t, _p) = alice(representations()).await;
    assert!(c.cmd("TYPE I").await.starts_with("200 "));
    assert_eq!(c.cmd("MODE B").await, "200 block mode\r\n");
    stored(&mut c, "STOR b.bin", b"\x00\x00\x03abc\x40\x00\x02de").await;
    assert_eq!(
        raw(&mut c, "RETR b.bin").await,
        b"\x00\x00\x05abcde\x40\x00\x00"
    );
    // A listing travels the same way.
    let list = raw(&mut c, "NLST").await;
    assert_eq!(list[0], 0);
    assert!(list.ends_with(b"\x40\x00\x00"));
    assert_eq!(c.cmd("MODE C").await, "200 compressed mode\r\n");
    assert_eq!(raw(&mut c, "RETR b.bin").await, b"\x05abcde\x00\x40");
    stored(&mut c, "STOR c.bin", b"\x01a\x83b\xc2\x00\x40").await;
    assert!(c.cmd("MODE S").await.starts_with("200 "));
    assert_eq!(raw(&mut c, "RETR b.bin").await, b"abcde");
    assert_eq!(raw(&mut c, "RETR c.bin").await, b"abbb\0\0");
    // A block upload cut before its end mark is not a complete file.
    assert!(c.cmd("MODE B").await.starts_with("200 "));
    let (_, done) = upload(&mut c, "STOR cut.bin", b"\x00\x00\x09abc").await;
    assert!(done.starts_with('4'), "{done}");
    // REIN goes back to the stream.
    assert!(c.cmd("REIN").await.starts_with('2'));
    login_alice(&mut c).await;
    assert!(c.cmd("TYPE I").await.starts_with("200 "));
    assert_eq!(raw(&mut c, "RETR b.bin").await, b"abcde");
}

#[tokio::test]
async fn record_structure_and_ebcdic_work_on_lines() {
    let (mut c, _t, _p) = alice(representations()).await;
    assert!(c.cmd("TYPE A").await.starts_with("200 "));
    assert_eq!(c.cmd("STRU R").await, "200 record structure\r\n");
    stored(&mut c, "STOR r.txt", b"one\xff\x01two\xff\x03").await;
    assert_eq!(
        raw(&mut c, "RETR r.txt").await,
        b"one\xff\x01two\xff\x01\xff\x02"
    );
    assert!(c.cmd("STRU F").await.starts_with("200 "));
    assert_eq!(c.cmd("TYPE E").await, "200 ebcdic\r\n");
    stored(&mut c, "STOR e.txt", &[0xC8, 0x89, 0x15]).await;
    assert_eq!(raw(&mut c, "RETR e.txt").await, [0xC8, 0x89, 0x15]);
    assert!(c.cmd("TYPE I").await.starts_with("200 "));
    assert_eq!(raw(&mut c, "RETR e.txt").await, b"Hi\n");
    assert_eq!(raw(&mut c, "RETR r.txt").await, b"one\ntwo\n");
}

#[tokio::test]
async fn lang_is_a_command_only_where_the_persona_has_it() {
    let (mut c, _t, _p) = alice(representations()).await;
    assert_eq!(c.cmd("LANG").await, "200 language \r\n");
    assert_eq!(c.cmd("LANG FR-fr").await, "200 language FR-fr\r\n");
    assert_eq!(c.cmd("LANG de").await, "504 no de\r\n");
    let (mut plain, _t, _p) = alice(persona_with(|_| {})).await;
    let unknown = plain.cmd("XYZZY").await.replace("XYZZY", "LANG");
    assert_eq!(plain.cmd("LANG en").await, unknown);
    // And the offers need the command they belong to.
    let mut p = persona("kestrel");
    p.commands.stru = None;
    p.commands.stru_record = Some(reply(200, "record structure"));
    assert!(p.validate().is_err());
}

// ---------------------------------------------------------------------------------------------
// Trailing white space in a password
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_space_behind_a_password_is_part_of_it_and_is_recorded() {
    let persona = persona_with(|p| {
        p.wire.trim_trailing_whitespace = true;
        p.wire.untrimmed_verbs = vec!["USER".into(), "PASS".into()];
    });
    let (svc, probes) = services("kestrel");
    let (mut c, _t) = start(persona, svc, loopback_conn(), env());
    c.reply().await;
    assert!(c.cmd("USER alice").await.starts_with("331 "));
    let refused = c.cmd("PASS wonderland ").await;
    assert!(refused.starts_with("530 "), "{refused}");
    let recorded: Vec<CapturedSecret> = probes
        .kinds()
        .into_iter()
        .filter_map(|k| match k {
            FtpEventKind::Credential { credential, .. } => Some(credential.secret),
            _ => None,
        })
        .collect();
    assert_eq!(
        recorded,
        vec![CapturedSecret::Plaintext {
            password: "wonderland ".into()
        }]
    );
}
