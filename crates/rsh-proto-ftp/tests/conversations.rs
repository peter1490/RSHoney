//! Byte-exact control conversations for the two illustrative personas, state violations and
//! limits under paused time.

mod common;

use std::time::Duration;

use common::*;
use rsh_base::{AuthDecision, CapturedSecret, ConnInfo};
use rsh_proto_ftp::{AnomalyKind, EndReason, FtpEventKind, LineEndingSeen, PathShape};

const KESTREL_BANNER: &str =
    "220 Kestrel FTPd 2.4 at kestrel-01.example.test - hello 203.0.113.57\r\n";

const KESTREL_FEAT: &str = "211-Kestrel extensions:\r\n AUTH TLS\r\n EPRT\r\n EPSV\r\n MDTM\r\n PASV\r\n PBSZ\r\n PROT\r\n REST STREAM\r\n SIZE\r\n UTF8\r\n211 End\r\n";

#[tokio::test(start_paused = true)]
async fn kestrel_conversation_is_byte_exact() {
    let (svc, probes) = services("kestrel");
    let (mut c, task) = start(kestrel(), svc, ConnInfo::for_test(), env());
    assert_eq!(c.reply().await, KESTREL_BANNER);
    assert_eq!(c.cmd("SYST").await, "215 UNIX Type: L8\r\n");
    assert_eq!(c.cmd("FEAT").await, KESTREL_FEAT);
    assert_eq!(c.cmd("PWD").await, "530 Kestrel: log in first\r\n");
    assert_eq!(c.cmd("FROB x").await, "500 Kestrel: what is FROB?\r\n");
    assert_eq!(
        c.cmd("PASS early").await,
        "503 Kestrel: USER comes first\r\n"
    );
    assert_eq!(
        c.cmd("user alice").await,
        "331 Kestrel: password for alice please\r\n"
    );
    assert_eq!(
        c.cmd("PASS wonderland").await,
        "230 Kestrel: welcome alice\r\n"
    );
    assert_eq!(c.cmd("PWD").await, "257 \"/\" is where you are\r\n");
    assert_eq!(
        c.cmd("CWD projects").await,
        "250 Kestrel: now in /projects\r\n"
    );
    assert_eq!(
        c.cmd("XPWD").await,
        "257 \"/projects\" is where you are\r\n"
    );
    assert_eq!(c.cmd("CDUP").await, "250 Kestrel: now in /\r\n");
    assert_eq!(
        c.cmd("CWD ../../etc").await,
        "550 Kestrel: cannot enter that\r\n"
    );
    assert_eq!(c.cmd("CWD ../../..").await, "250 Kestrel: now in /\r\n");
    assert_eq!(c.cmd("TYPE I").await, "200 Kestrel: type I\r\n");
    assert_eq!(c.cmd("TYPE X").await, "504 Kestrel: type unknown\r\n");
    assert_eq!(c.cmd("SIZE notes.txt").await, "213 18\r\n");
    assert_eq!(
        c.cmd("SIZE projects").await,
        "550 Kestrel: no size for that\r\n"
    );
    assert_eq!(c.cmd("MDTM notes.txt").await, "213 20251120101500\r\n");
    assert_eq!(c.cmd("MKD new dir").await, "257 \"/new dir\" made\r\n");
    assert_eq!(c.cmd("RNFR new dir").await, "350 Kestrel: new name?\r\n");
    assert_eq!(c.cmd("RNTO renamed").await, "250 Kestrel: renamed\r\n");
    assert_eq!(c.cmd("RNTO again").await, "503 Kestrel: RNFR first\r\n");
    assert_eq!(
        c.cmd("RMD renamed").await,
        "250 Kestrel: directory removed\r\n"
    );
    assert_eq!(
        c.cmd("DELE nope").await,
        "550 Kestrel: cannot delete that\r\n"
    );
    assert_eq!(c.cmd("SITE UMASK").await, "200 Kestrel: umask is 027\r\n");
    assert_eq!(
        c.cmd("SITE frob it").await,
        "500 Kestrel: SITE FROB unknown\r\n"
    );
    assert_eq!(c.cmd("SITE").await, "501 Kestrel: SITE what?\r\n");
    assert_eq!(
        c.cmd("STAT").await,
        "211-Kestrel status:\r\n   peer 203.0.113.57\r\n   user alice\r\n211 End of status\r\n"
    );
    assert_eq!(
        c.cmd("STAT notes.txt").await,
        "213-Kestrel listing of /notes.txt:\r\n\
         -rw-------   1 alice    users          18 Nov 20 10:15 notes.txt\r\n\
         213 End of listing\r\n"
    );
    assert_eq!(c.cmd("MODE B").await, "504 Kestrel: stream mode only\r\n");
    assert_eq!(c.cmd("STRU F").await, "200 Kestrel: structure F\r\n");
    assert_eq!(
        c.cmd("REST 100").await,
        "350 Kestrel: restarting at 100\r\n"
    );
    assert_eq!(c.cmd("REST -1").await, "501 Kestrel: bad offset\r\n");
    assert_eq!(c.cmd("ALLO 10").await, "202 Kestrel: no need to ALLO\r\n");
    assert_eq!(c.cmd("ABOR").await, "225 Kestrel: nothing to abort\r\n");
    assert_eq!(
        c.cmd("OPTS UTF8 ON").await,
        "200 Kestrel: UTF-8 always on\r\n"
    );
    assert_eq!(
        c.cmd("OPTS MLST type;").await,
        "501 Kestrel: option unknown\r\n"
    );
    assert_eq!(
        c.cmd("MLSD").await,
        "502 Kestrel: MLSD is not available\r\n"
    );
    assert_eq!(
        c.cmd("HELP RETR").await,
        "214 Kestrel: no details for RETR\r\n"
    );
    assert_eq!(c.cmd("LIST").await, "425 Kestrel: PASV or PORT first\r\n");
    assert_eq!(c.cmd("CCC").await, "534 Kestrel: CCC refused\r\n");
    assert_eq!(
        c.cmd("PASS again").await,
        "503 Kestrel: you are already in\r\n"
    );
    assert_eq!(c.cmd("NOOP").await, "200 Kestrel: still here\r\n");
    assert_eq!(c.cmd("QUIT").await, "221 Kestrel: see you\r\n");
    assert!(c.read_to_end().await.is_empty());

    let summary = task.await.unwrap().unwrap();
    assert_eq!(summary.end_reason, EndReason::Quit);
    assert_eq!(summary.authenticated_as.as_deref(), Some("alice"));
    assert_eq!(summary.user.as_deref(), Some("alice"));
    // The login, and two passwords refused without a check (before USER, and once logged in).
    assert_eq!(summary.credentials, 3);
    assert!(!summary.anonymous);

    let kinds = probes.kinds();
    assert!(matches!(
        kinds.first(),
        Some(FtpEventKind::SessionStart { tls: false })
    ));
    assert!(matches!(
        kinds.last(),
        Some(FtpEventKind::SessionEnd(EndReason::Quit))
    ));
    // The traversal attempt is reported with its shape.
    assert!(kinds.iter().any(|k| matches!(
        k,
        FtpEventKind::Anomaly { kind: AnomalyKind::PathTraversal, shapes, .. }
            if shapes.contains(&PathShape::AboveRoot)
    )));
    // Every command produced an event carrying its raw bytes and reply codes.
    let size = kinds
        .iter()
        .find_map(|k| match k {
            FtpEventKind::Command {
                verb, raw, replies, ..
            } if verb == "SIZE" => Some((raw.clone(), replies.clone())),
            _ => None,
        })
        .unwrap();
    assert_eq!(size, (b"SIZE notes.txt".to_vec(), vec![213]));
    // Filesystem changes went to alice's overlay, not to the seed.
    assert!(
        kinds
            .iter()
            .any(|k| matches!(k, FtpEventKind::FsChange { error: None, .. }))
    );
}

#[tokio::test(start_paused = true)]
async fn lumen_conversation_is_byte_exact() {
    let (svc, probes) = services("lumen");
    let (mut c, task) = start(lumen(), svc, ConnInfo::for_test(), env());
    let t0 = tokio::time::Instant::now();
    assert_eq!(
        c.reply().await,
        "220-Lumen NAS file service\r\n220 Authorised users only\r\n"
    );
    assert!(t0.elapsed() >= Duration::from_millis(250));
    // Verbs are upper case only: `user` is unknown.
    assert_eq!(c.cmd("user bob").await, "530 Lumen: not logged in\r\n");
    assert_eq!(c.cmd("CLNT robot/1.0").await, "200 Lumen: noted\r\n");
    assert_eq!(c.cmd("").await, "500 Lumen: empty command\r\n");
    // Telnet bytes are taken literally: the verb is not ASCII.
    c.send(b"\xff\xf4\xff\xf2NOOP\r\n").await;
    assert_eq!(c.reply().await, "530 Lumen: not logged in\r\n");
    // A bare LF does not end a line: both lines arrive as one.
    c.send(b"SYST\nSYST\r\n").await;
    assert_eq!(c.reply().await, "530 Lumen: not logged in\r\n");
    assert_eq!(c.cmd("SYST").await, "215 UNIX emulated by Lumen\r\n");
    assert_eq!(
        c.cmd("USER   bob   ").await,
        "331 Lumen: password required\r\n"
    );
    let t1 = tokio::time::Instant::now();
    assert_eq!(c.cmd("PASS nope").await, "530 Lumen: login failed\r\n");
    let waited = t1.elapsed();
    assert!(waited >= Duration::from_millis(100) && waited <= Duration::from_millis(300));
    assert_eq!(c.cmd("PASS again").await, "503 Lumen: send USER\r\n");
    assert_eq!(c.cmd("USER bob").await, "331 Lumen: password required\r\n");
    // Second failure reaches the limit: the failure reply, then the connection closes.
    assert_eq!(
        c.cmd("PASS still-wrong").await,
        "530 Lumen: login failed\r\n"
    );
    assert!(c.read_to_end().await.is_empty());
    let summary = task.await.unwrap().unwrap();
    assert_eq!(summary.end_reason, EndReason::LoginLimit);
    assert_eq!(summary.failed_logins, 2);
    assert_eq!(summary.user.as_deref(), Some("bob"));
    let anomalies: Vec<AnomalyKind> = probes
        .kinds()
        .into_iter()
        .filter_map(|k| match k {
            FtpEventKind::Anomaly { kind, .. } => Some(kind),
            _ => None,
        })
        .collect();
    assert!(anomalies.contains(&AnomalyKind::BinaryVerb));
}

#[tokio::test(start_paused = true)]
async fn lumen_logged_in_commands() {
    let (svc, _probes) = services("lumen");
    let (mut c, _task) = start(lumen(), svc, ConnInfo::for_test(), env());
    c.reply().await;
    assert_eq!(
        c.cmd("USER alice").await,
        "331 Lumen: password required\r\n"
    );
    assert_eq!(c.cmd("PASS wonderland").await, "230 Lumen: logged in\r\n");
    assert_eq!(c.cmd("USER bob").await, "503 Lumen: already logged in\r\n");
    assert_eq!(c.cmd("PWD").await, "257 \"/\" is current folder.\r\n");
    // Case-insensitive names, backslash separators.
    assert_eq!(
        c.cmd("CWD public\\PHOTOS").await,
        "250 Lumen: folder changed\r\n"
    );
    // The path is echoed as typed (no case canonicalisation).
    assert_eq!(
        c.cmd("PWD").await,
        "257 \"/public/PHOTOS\" is current folder.\r\n"
    );
    // `..` above the root fails on this product.
    assert_eq!(
        c.cmd("CWD ../../..").await,
        "550 Lumen: folder not found\r\n"
    );
    assert_eq!(c.cmd("CWD /").await, "250 Lumen: folder changed\r\n");
    assert_eq!(
        c.cmd("SIZE public/readme.txt").await,
        "550 Lumen: SIZE needs binary type\r\n"
    );
    assert_eq!(c.cmd("TYPE L 8").await, "200 Lumen: type set to L 8\r\n");
    assert_eq!(c.cmd("SIZE public/readme.txt").await, "213 21\r\n");
    assert_eq!(c.cmd("SIZE").await, "501 Lumen: parameter required\r\n");
    assert_eq!(c.cmd("MKD x").await, "502 Lumen: not supported\r\n");
    assert_eq!(c.cmd("HELP").await, "502 Lumen: not supported\r\n");
    assert_eq!(c.cmd("EPSV").await, "502 Lumen: not supported\r\n");
    assert_eq!(c.cmd("OPTS UTF8 OFF").await, "200 Lumen: UTF8 off\r\n");
    assert_eq!(
        c.cmd("MLST /Public/ReadMe.TXT").await,
        "250-Lumen facts:\r\n Type=file;Size=21;Modify=20251224183000;Perm=rwadf; /Public/ReadMe.TXT\r\n250 Lumen end\r\n"
    );
    assert_eq!(
        c.cmd("OPTS MLST size;UNIX.mode;").await,
        "200 MLST OPTS Size;UNIX.mode;\r\n"
    );
    assert_eq!(
        c.cmd("MLST /Admin").await,
        "250-Lumen facts:\r\n UNIX.mode=0777; /Admin\r\n250 Lumen end\r\n"
    );
    assert_eq!(c.cmd("MLST /nope").await, "550 Lumen: path not found\r\n");
    assert_eq!(
        c.cmd("PORT 127,0,0,1,0,80").await,
        "504 Lumen: port refused\r\n"
    );
    assert_eq!(c.cmd("PORT 1,2,3").await, "501 Lumen: bad PORT\r\n");
    assert_eq!(c.cmd("QUIT").await, "221 Lumen: goodbye\r\n");
}

#[tokio::test(start_paused = true)]
async fn lumen_discards_pipelined_input() {
    let (svc, probes) = services("lumen");
    let (mut c, task) = start(lumen(), svc, ConnInfo::for_test(), env());
    c.reply().await;
    c.send(b"USER bob\r\nPASS x\r\nSYST\r\n").await;
    assert_eq!(c.reply().await, "331 Lumen: password required\r\n");
    // Nothing else is answered: the pipelined lines were dropped. They are still recorded.
    assert_eq!(c.cmd("QUIT").await, "221 Lumen: goodbye\r\n");
    let summary = task.await.unwrap().unwrap();
    assert_eq!(summary.commands, 4);
    assert_eq!(summary.credentials, 1);
    let served: Vec<(String, bool)> = probes
        .kinds()
        .into_iter()
        .filter_map(|k| match k {
            FtpEventKind::Command { verb, served, .. } => Some((verb, served)),
            _ => None,
        })
        .collect();
    let served: Vec<(&str, bool)> = served.iter().map(|(v, s)| (v.as_str(), *s)).collect();
    assert_eq!(
        served,
        [
            ("USER", true),
            ("PASS", false),
            ("SYST", false),
            ("QUIT", true)
        ]
    );
}

/// A `USER` line the server drops is recorded and changes nothing in the live session.
#[tokio::test(start_paused = true)]
async fn a_discarded_user_line_does_not_change_the_session() {
    let (svc, _probes) = services("lumen");
    let (mut c, task) = start(lumen(), svc, ConnInfo::for_test(), env());
    c.reply().await;
    c.send(b"USER alice\r\nUSER bob\r\n").await;
    assert_eq!(c.reply().await, "331 Lumen: password required\r\n");
    assert_eq!(c.cmd("QUIT").await, "221 Lumen: goodbye\r\n");
    let summary = task.await.unwrap().unwrap();
    assert_eq!(summary.commands, 3);
    assert_eq!(summary.user.as_deref(), Some("alice"));
}

#[tokio::test(start_paused = true)]
async fn kestrel_processes_pipelined_input_in_order() {
    let (svc, _probes) = services("kestrel");
    let (mut c, _task) = start(kestrel(), svc, ConnInfo::for_test(), env());
    c.reply().await;
    c.send(b"USER alice\r\nPASS wonderland\r\nPWD\nNOOP\r\n")
        .await;
    assert_eq!(
        c.reply().await,
        "331 Kestrel: password for alice please\r\n"
    );
    assert_eq!(c.reply().await, "230 Kestrel: welcome alice\r\n");
    assert_eq!(c.reply().await, "257 \"/\" is where you are\r\n");
    assert_eq!(c.reply().await, "200 Kestrel: still here\r\n");
}

#[tokio::test(start_paused = true)]
async fn kestrel_strips_telnet_sequences() {
    let (svc, probes) = services("kestrel");
    let (mut c, _task) = start(kestrel(), svc, ConnInfo::for_test(), env());
    c.reply().await;
    c.send(b"\xff\xf4\xff\xf2NOOP\r\n").await;
    assert_eq!(c.reply().await, "200 Kestrel: still here\r\n");
    assert!(probes.kinds().iter().any(|k| matches!(
        k,
        FtpEventKind::Anomaly {
            kind: AnomalyKind::TelnetSequence,
            ..
        }
    )));
}

#[tokio::test(start_paused = true)]
async fn anonymous_login_and_jail() {
    let (svc, probes) = services("kestrel");
    let (mut c, task) = start(kestrel(), svc, ConnInfo::for_test(), env());
    c.reply().await;
    assert_eq!(
        c.cmd("USER Anonymous").await,
        "331 Kestrel: guest login, any password\r\n"
    );
    assert_eq!(
        c.cmd("PASS ").await,
        "230 Kestrel: guest access granted\r\n"
    );
    assert_eq!(c.cmd("PWD").await, "257 \"/\" is where you are\r\n");
    assert_eq!(c.cmd("CWD /pub").await, "250 Kestrel: now in /pub\r\n");
    assert_eq!(c.cmd("SIZE readme.txt").await, "213 37\r\n");
    // The jail holds: /etc of the host tree is not reachable.
    assert_eq!(
        c.cmd("CWD ../../../home/alice").await,
        "550 Kestrel: cannot enter that\r\n"
    );
    assert_eq!(c.cmd("MKD /pub/x").await, "550 Kestrel: not allowed\r\n");
    assert_eq!(
        c.cmd("DELE readme.txt").await,
        "550 Kestrel: not allowed\r\n"
    );
    c.cmd("QUIT").await;
    let summary = task.await.unwrap().unwrap();
    assert!(summary.anonymous);
    assert_eq!(summary.authenticated_as.as_deref(), Some("anonymous"));
    let cred = probes
        .kinds()
        .into_iter()
        .find_map(|k| match k {
            FtpEventKind::Credential {
                credential,
                decision,
                username_raw,
                ..
            } => Some((credential, decision, username_raw)),
            _ => None,
        })
        .unwrap();
    assert_eq!(cred.0.mechanism, "anonymous");
    assert_eq!(cred.2, b"Anonymous".to_vec());
    assert!(matches!(cred.1, AuthDecision::Accept { .. }));
}

#[tokio::test(start_paused = true)]
async fn credentials_are_captured_and_pass_is_redacted() {
    let (svc, probes) = services("kestrel");
    let (mut c, _task) = start(kestrel(), svc, ConnInfo::for_test(), env());
    c.reply().await;
    c.cmd("USER root").await;
    let t = tokio::time::Instant::now();
    assert_eq!(c.cmd("PASS toor").await, "530 Kestrel: access denied\r\n");
    assert!(t.elapsed() >= Duration::from_millis(1500));
    c.send(b"USER alice\r\n").await;
    c.reply().await;
    c.send(b"PASS \xc3w\xfe\r\n").await;
    assert_eq!(c.reply().await, "530 Kestrel: access denied\r\n");
    c.cmd("USER alice").await;
    assert_eq!(
        c.cmd("PASS wonderland").await,
        "230 Kestrel: welcome alice\r\n"
    );

    let creds: Vec<_> = probes
        .kinds()
        .into_iter()
        .filter_map(|k| match k {
            FtpEventKind::Credential {
                credential,
                decision,
                ..
            } => Some((credential, decision)),
            _ => None,
        })
        .collect();
    assert_eq!(creds.len(), 3);
    assert_eq!(creds[0].0.username.as_deref(), Some("root"));
    assert_eq!(
        creds[0].0.secret,
        CapturedSecret::Plaintext {
            password: "toor".into()
        }
    );
    assert_eq!(creds[0].1, AuthDecision::Reject);
    assert_eq!(
        creds[1].0.secret,
        CapturedSecret::PlaintextBytes {
            password: vec![0xc3, b'w', 0xfe]
        }
    );
    assert_eq!(
        creds[2].1,
        AuthDecision::Accept {
            principal: "alice".into()
        }
    );
    // The PASS command event never carries the password.
    for k in probes.kinds() {
        if let FtpEventKind::Command {
            verb,
            raw,
            redacted,
            ..
        } = k
            && verb == "PASS"
        {
            assert!(redacted);
            assert_eq!(raw, b"PASS ".to_vec());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn failed_login_limit_sends_limit_reply() {
    let (svc, _probes) = services("kestrel");
    let (mut c, task) = start(kestrel(), svc, ConnInfo::for_test(), env());
    c.reply().await;
    for _ in 0..2 {
        c.cmd("USER x").await;
        assert_eq!(c.cmd("PASS y").await, "530 Kestrel: access denied\r\n");
    }
    c.cmd("USER x").await;
    c.send(b"PASS y\r\n").await;
    assert_eq!(c.reply().await, "530 Kestrel: access denied\r\n");
    assert_eq!(c.reply().await, "421 Kestrel: too many failures\r\n");
    assert!(c.read_to_end().await.is_empty());
    assert_eq!(
        task.await.unwrap().unwrap().end_reason,
        EndReason::LoginLimit
    );
}

#[tokio::test(start_paused = true)]
async fn login_timeout_then_idle_timeout() {
    let (svc, _p) = services("kestrel");
    let (mut c, task) = start(kestrel(), svc, ConnInfo::for_test(), env());
    c.reply().await;
    let t = tokio::time::Instant::now();
    assert_eq!(c.reply().await, "421 Kestrel: login took too long\r\n");
    assert_eq!(t.elapsed(), Duration::from_secs(120));
    assert_eq!(
        task.await.unwrap().unwrap().end_reason,
        EndReason::LoginTimeout
    );

    let (svc, _p) = services("kestrel");
    let (mut c, task) = start(kestrel(), svc, ConnInfo::for_test(), env());
    c.reply().await;
    login_alice(&mut c).await;
    let t = tokio::time::Instant::now();
    assert_eq!(c.reply().await, "421 Kestrel: idle too long, bye\r\n");
    assert_eq!(t.elapsed(), Duration::from_secs(300));
    assert_eq!(
        task.await.unwrap().unwrap().end_reason,
        EndReason::IdleTimeout
    );
}

#[tokio::test(start_paused = true)]
async fn session_time_limit() {
    let mut p = persona("kestrel");
    p.limits.max_session_secs = 100;
    let (svc, _p) = services("kestrel");
    let (mut c, task) = start(std::sync::Arc::new(p), svc, ConnInfo::for_test(), env());
    c.reply().await;
    login_alice(&mut c).await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(c.cmd("NOOP").await, "200 Kestrel: still here\r\n");
    let t = tokio::time::Instant::now();
    assert_eq!(c.reply().await, "421 Kestrel: session time is up\r\n");
    assert_eq!(t.elapsed(), Duration::from_secs(40));
    assert_eq!(
        task.await.unwrap().unwrap().end_reason,
        EndReason::SessionLimit
    );
}

#[tokio::test(start_paused = true)]
async fn over_long_lines() {
    // Kestrel answers and carries on.
    let (svc, probes) = services("kestrel");
    let (mut c, _task) = start(kestrel(), svc, ConnInfo::for_test(), env());
    c.reply().await;
    let mut long = vec![b'A'; 5000];
    long.extend_from_slice(b"\r\n");
    c.send(&long).await;
    assert_eq!(c.reply().await, "500 Kestrel: input line too long\r\n");
    assert_eq!(c.cmd("NOOP").await, "200 Kestrel: still here\r\n");
    assert!(probes.kinds().iter().any(|k| matches!(
        k,
        FtpEventKind::Anomaly {
            kind: AnomalyKind::OverLongLine,
            ..
        }
    )));

    // Lumen answers and disconnects.
    let (svc, _p) = services("lumen");
    let (mut c, task) = start(lumen(), svc, ConnInfo::for_test(), env());
    c.reply().await;
    c.send(&long).await;
    assert_eq!(c.reply().await, "500 Lumen: line rejected\r\n");
    assert!(c.read_to_end().await.is_empty());
    assert_eq!(
        task.await.unwrap().unwrap().end_reason,
        EndReason::PolicyClose
    );
}

#[tokio::test(start_paused = true)]
async fn oversized_argument_and_bare_lf_are_reported() {
    let (svc, probes) = services("kestrel");
    let (mut c, _task) = start(kestrel(), svc, ConnInfo::for_test(), env());
    c.reply().await;
    login_alice(&mut c).await;
    let arg = "B".repeat(300);
    c.send(format!("CWD {arg}\n").as_bytes()).await;
    assert_eq!(c.reply().await, "550 Kestrel: cannot enter that\r\n");
    let kinds = probes.kinds();
    assert!(kinds.iter().any(|k| matches!(
        k,
        FtpEventKind::Anomaly {
            kind: AnomalyKind::OversizedArgument,
            ..
        }
    )));
    assert!(kinds.iter().any(|k| matches!(
        k,
        FtpEventKind::Anomaly {
            kind: AnomalyKind::BareLfLineEnding,
            ..
        }
    )));
    assert!(kinds.iter().any(|k| matches!(
        k,
        FtpEventKind::Command { verb, line_ending: LineEndingSeen::Lf, .. } if verb == "CWD"
    )));
}

#[tokio::test(start_paused = true)]
async fn active_mode_is_reported_and_bounce_refused() {
    let (svc, probes) = services("kestrel");
    let (mut c, task) = start(kestrel(), svc, ConnInfo::for_test(), env());
    c.reply().await;
    login_alice(&mut c).await;
    // A third-party target: refused at command time by this persona.
    assert_eq!(
        c.cmd("PORT 192,0,2,10,0,25").await,
        "500 Kestrel: third-party address refused\r\n"
    );
    // The client's own address: accepted, but the default provider never dials.
    assert_eq!(
        c.cmd("EPRT |1|203.0.113.57|40001|").await,
        "200 Kestrel: EPRT ok\r\n"
    );
    assert_eq!(
        c.cmd("LIST").await,
        "425 Kestrel: cannot open data connection\r\n"
    );
    assert_eq!(
        c.cmd("EPRT |3|x|1|").await,
        "522 Kestrel: protocol unsupported (1,2)\r\n"
    );
    assert_eq!(
        c.cmd("PORT 1,2,3,4,5").await,
        "501 Kestrel: bad address\r\n"
    );
    assert_eq!(
        c.cmd("EPSV ALL").await,
        "200 Kestrel: EPSV only from now\r\n"
    );
    assert_eq!(c.cmd("PASV").await, "503 Kestrel: EPSV ALL is in force\r\n");
    assert_eq!(
        c.cmd("PORT 203,0,113,57,1,1").await,
        "503 Kestrel: EPSV ALL is in force\r\n"
    );
    c.cmd("QUIT").await;
    let summary = task.await.unwrap().unwrap();
    assert_eq!(summary.active_targets.len(), 2);
    let kinds = probes.kinds();
    let targets: Vec<(bool, bool)> = kinds
        .iter()
        .filter_map(|k| match k {
            FtpEventKind::ActiveTarget {
                foreign, accepted, ..
            } => Some((*foreign, *accepted)),
            _ => None,
        })
        .collect();
    assert_eq!(targets, vec![(true, false), (false, true)]);
    assert!(kinds.iter().any(|k| matches!(
        k,
        FtpEventKind::Anomaly {
            kind: AnomalyKind::BounceAttempt,
            ..
        }
    )));
    assert!(kinds.iter().any(|k| matches!(
        k,
        FtpEventKind::DataConnection {
            outcome: rsh_proto_ftp::DataOutcome::Refused,
            ..
        }
    )));
}

#[tokio::test(start_paused = true)]
async fn shutdown_signal_ends_the_session() {
    let (svc, probes) = services("kestrel");
    let (mut c, task) = start(kestrel(), svc, ConnInfo::for_test(), env());
    c.reply().await;
    probes.shutdown.cancel();
    assert_eq!(c.reply().await, "421 Kestrel: going down\r\n");
    assert_eq!(task.await.unwrap().unwrap().end_reason, EndReason::Shutdown);
}

#[tokio::test(start_paused = true)]
async fn client_close_mid_line_is_reported() {
    let (svc, probes) = services("kestrel");
    let (mut c, task) = start(kestrel(), svc, ConnInfo::for_test(), env());
    c.reply().await;
    c.send(b"USER half").await;
    drop(c);
    assert_eq!(
        task.await.unwrap().unwrap().end_reason,
        EndReason::ClientClosed
    );
    assert!(probes.kinds().iter().any(|k| matches!(
        k,
        FtpEventKind::Anomaly { kind: AnomalyKind::UnterminatedLine, raw: Some(r), .. }
            if r == b"USER half"
    )));
}

#[tokio::test(start_paused = true)]
async fn rein_resets_the_login() {
    let mut p = persona("kestrel");
    p.commands.rein = Some(rsh_proto_ftp::Reply::simple(220, "Kestrel: fresh start").unwrap());
    let (svc, _p) = services("kestrel");
    let (mut c, _task) = start(std::sync::Arc::new(p), svc, ConnInfo::for_test(), env());
    c.reply().await;
    login_alice(&mut c).await;
    assert_eq!(c.cmd("REIN").await, "220 Kestrel: fresh start\r\n");
    assert_eq!(c.cmd("PWD").await, "530 Kestrel: log in first\r\n");
}

#[tokio::test]
async fn invalid_persona_is_rejected_before_any_byte() {
    let mut p = persona("kestrel");
    p.limits.line_max = 3;
    let (svc, _p) = services("kestrel");
    let (mut c, task) = start(std::sync::Arc::new(p), svc, ConnInfo::for_test(), env());
    let err = task.await.unwrap().unwrap_err();
    assert!(err.to_string().contains("limits.line_max"), "{err}");
    assert!(c.read_to_end().await.is_empty());
}
