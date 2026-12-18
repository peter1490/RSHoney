//! Data transfers over real loopback TCP data connections (port 0) with an in-memory control
//! connection: passive both directions, REST, ABOR, ASCII conversion, upload hashing and caps,
//! the peer check and active mode.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use rsh_base::ConnInfo;
use rsh_proto_ftp::{
    AnomalyKind, DataOutcome, EndReason, FtpEventKind, FtpFileSystem, FtpPath, WriteMode,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn sha(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

/// A logged-in Kestrel session as alice, control from loopback.
async fn alice() -> (Client<tokio::io::DuplexStream>, Task, Probes) {
    let (svc, probes) = services("kestrel");
    let (mut c, task) = start(kestrel(), svc, loopback_conn(), env());
    c.reply().await;
    login_alice(&mut c).await;
    (c, task, probes)
}

async fn anonymous() -> (Client<tokio::io::DuplexStream>, Task, Probes) {
    let (svc, probes) = services("kestrel");
    let (mut c, task) = start(kestrel(), svc, loopback_conn(), env());
    c.reply().await;
    c.cmd("USER anonymous").await;
    assert!(c.cmd("PASS guest@").await.starts_with("230 "));
    (c, task, probes)
}

#[tokio::test]
async fn passive_list_of_home() {
    let (mut c, _t, probes) = alice().await;
    let port = pasv_port(&c.cmd("PASV").await);
    let data = data_connect(port).await;
    assert_eq!(c.cmd("LIST").await, "150 Kestrel: listing follows\r\n");
    let body = read_all(data).await;
    assert_eq!(c.reply().await, "226 Kestrel: listing done\r\n");
    assert_eq!(
        String::from_utf8(body).unwrap(),
        "total 5\r\n\
         -rw-------   1 alice    users          18 Nov 20 10:15 notes.txt\r\n\
         drwxr-xr-x   2 alice    users        4096 Nov 20 10:15 projects\r\n"
    );
    let kinds = probes.kinds();
    assert!(kinds.iter().any(|k| matches!(
        k,
        FtpEventKind::Listing { verb, entries: 2, .. } if verb == "LIST"
    )));
    assert!(kinds.iter().any(|k| matches!(
        k,
        FtpEventKind::DataConnection {
            outcome: DataOutcome::Established,
            tls: false,
            ..
        }
    )));
}

#[tokio::test]
async fn pasv_reply_announces_control_address() {
    let (mut c, _t, _p) = alice().await;
    let r = c.cmd("PASV").await;
    let port = pasv_port(&r);
    assert_eq!(
        r,
        format!(
            "227 Kestrel passive (127,0,0,1,{},{})\r\n",
            port / 256,
            port % 256
        )
    );
    let r = c.cmd("EPSV").await;
    assert_eq!(
        r,
        format!("229 Kestrel extended passive (|||{}|)\r\n", epsv_port(&r))
    );
    assert_eq!(
        c.cmd("EPSV 2").await,
        "522 Kestrel: protocol unsupported (1,2)\r\n"
    );
}

#[tokio::test]
async fn anonymous_list_all_with_links_hidden_and_old_files() {
    let (mut c, _t, _p) = anonymous().await;
    let port = epsv_port(&c.cmd("EPSV").await);
    let data = data_connect(port).await;
    assert_eq!(
        c.cmd("LIST -la /pub").await,
        "150 Kestrel: listing follows\r\n"
    );
    let body = String::from_utf8(read_all(data).await).unwrap();
    assert_eq!(c.reply().await, "226 Kestrel: listing done\r\n");
    assert_eq!(
        body,
        "total 65559\r\n\
         drwxr-xr-x   2 ftp      ftp          4096 Nov 20 10:15 .\r\n\
         drwxr-xr-x   4 ftp      ftp          4096 Nov 20 10:15 ..\r\n\
         -rw-r--r--   1 ftp      ftp             2 Nov 20 10:15 .listing-cache\r\n\
         -rw-r--r--   1 ftp      ftp          2048 Mar  4  2023 archive-2023.tar.gz\r\n\
         -rw-r--r--   1 ftp      ftp      67108864 Nov 20 10:15 big.iso\r\n\
         -rw-r--r--   1 ftp      ftp         10000 Nov 20 10:15 firmware.bin\r\n\
         lrwxrwxrwx   1 ftp      ftp            12 Nov 20 10:15 latest -> firmware.bin\r\n\
         -rw-r--r--   1 ftp      ftp            37 Nov 20 10:15 readme.txt\r\n"
    );
    // Without -a, hidden files and dot entries are not listed; NLST prefixes the argument.
    let port = epsv_port(&c.cmd("EPSV").await);
    let data = data_connect(port).await;
    assert_eq!(c.cmd("NLST pub").await, "150 Kestrel: listing follows\r\n");
    let body = String::from_utf8(read_all(data).await).unwrap();
    c.reply().await;
    assert_eq!(
        body,
        "pub/archive-2023.tar.gz\r\npub/big.iso\r\npub/firmware.bin\r\npub/latest\r\npub/readme.txt\r\n"
    );
}

#[tokio::test]
async fn retr_binary_with_hash_and_rest() {
    let (mut c, _t, probes) = anonymous().await;
    c.cmd("TYPE I").await;
    let port = epsv_port(&c.cmd("EPSV").await);
    let data = data_connect(port).await;
    assert_eq!(
        c.cmd("RETR /pub/firmware.bin").await,
        "150 Kestrel: sending firmware.bin (10000 bytes)\r\n"
    );
    let body = read_all(data).await;
    assert_eq!(c.reply().await, "226 Kestrel: sent 10000 bytes\r\n");
    let expected: Vec<u8> = b"KSTR".iter().copied().cycle().take(10_000).collect();
    assert_eq!(body, expected);

    assert_eq!(
        c.cmd("REST 9990").await,
        "350 Kestrel: restarting at 9990\r\n"
    );
    let port = epsv_port(&c.cmd("EPSV").await);
    let data = data_connect(port).await;
    c.cmd("RETR /pub/firmware.bin").await;
    let tail = read_all(data).await;
    assert_eq!(c.reply().await, "226 Kestrel: sent 10 bytes\r\n");
    assert_eq!(tail, &expected[9990..]);

    let downloads: Vec<(u64, u64, String, bool)> = probes
        .kinds()
        .into_iter()
        .filter_map(|k| match k {
            FtpEventKind::Download {
                offset,
                bytes,
                sha256,
                complete,
                ..
            } => Some((offset, bytes, sha256, complete)),
            _ => None,
        })
        .collect();
    assert_eq!(
        downloads,
        vec![
            (0, 10_000, sha(&expected), true),
            (9990, 10, sha(&expected[9990..]), true)
        ]
    );
}

#[tokio::test]
async fn retr_ascii_converts_line_endings() {
    let (mut c, _t, probes) = anonymous().await;
    let port = pasv_port(&c.cmd("PASV").await);
    let data = data_connect(port).await;
    assert_eq!(
        c.cmd("RETR pub/readme.txt").await,
        "150 Kestrel: sending readme.txt as text (37 bytes)\r\n"
    );
    let body = read_all(data).await;
    c.reply().await;
    assert_eq!(body, b"Kestrel public area.\r\nNothing to see.\r\n");
    assert!(probes.kinds().iter().any(|k| matches!(
        k,
        FtpEventKind::Download {
            bytes: 37,
            ascii: true,
            complete: true,
            ..
        }
    )));
}

#[tokio::test]
async fn retr_errors() {
    let (mut c, _t, _p) = anonymous().await;
    assert_eq!(
        c.cmd("RETR pub/readme.txt").await,
        "425 Kestrel: PASV or PORT first\r\n"
    );
    c.cmd("PASV").await;
    assert_eq!(c.cmd("RETR nope").await, "550 Kestrel: no such file\r\n");
    assert_eq!(c.cmd("RETR pub").await, "550 Kestrel: no such file\r\n");
}

#[tokio::test]
async fn stor_hashes_caps_and_lands_in_the_overlay() {
    let (mut c, _t, probes) = alice().await;
    c.cmd("TYPE I").await;
    let payload: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
    let port = epsv_port(&c.cmd("EPSV").await);
    let mut data = data_connect(port).await;
    assert_eq!(c.cmd("STOR drop.bin").await, "150 Kestrel: go ahead\r\n");
    data.write_all(&payload).await.unwrap();
    drop(data);
    assert_eq!(c.reply().await, "226 Kestrel: stored 20000 bytes\r\n");
    assert_eq!(c.cmd("SIZE drop.bin").await, "213 20000\r\n");

    // Read it back from the overlay.
    let port = epsv_port(&c.cmd("EPSV").await);
    let data = data_connect(port).await;
    c.cmd("RETR drop.bin").await;
    assert_eq!(read_all(data).await, payload);
    c.reply().await;

    let up = probes
        .kinds()
        .into_iter()
        .find_map(|k| match k {
            FtpEventKind::Upload {
                path,
                name_raw,
                mode,
                outcome,
                stored_in_sink,
                stored_in_fs,
                ..
            } => Some((path, name_raw, mode, outcome, stored_in_sink, stored_in_fs)),
            _ => None,
        })
        .unwrap();
    assert_eq!(up.0, "/home/alice/drop.bin");
    assert_eq!(up.1, b"drop.bin".to_vec());
    assert_eq!(up.2, WriteMode::Store);
    assert_eq!(up.3.size, 20_000);
    assert_eq!(up.3.sha256, sha(&payload));
    assert!(up.3.complete && !up.3.truncated);
    assert!(up.4 && up.5);
    let stored = probes.sink.uploads();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].data, payload);
    // Other principals do not see alice's file; the seed is untouched.
    let other = probes.overlays.get("bob");
    assert!(
        other
            .stat(&FtpPath::parse("/home/alice/drop.bin"))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn stor_over_cap_aborts_on_kestrel() {
    let (mut c, _t, probes) = alice().await;
    let port = epsv_port(&c.cmd("EPSV").await);
    let mut data = data_connect(port).await;
    c.cmd("STOR big.bin").await;
    let payload = vec![0x41u8; 200_000];
    let _ = data.write_all(&payload).await;
    drop(data);
    assert_eq!(c.reply().await, "552 Kestrel: upload too large\r\n");
    let outcome = probes
        .kinds()
        .into_iter()
        .find_map(|k| match k {
            FtpEventKind::Upload { outcome, .. } => Some(outcome),
            _ => None,
        })
        .unwrap();
    assert!(outcome.truncated && !outcome.complete);
    assert_eq!(outcome.stored, 65_536);
    assert_eq!(outcome.sha256, sha(&payload[..65_536]));
}

#[tokio::test]
async fn stor_over_cap_truncates_on_lumen() {
    let (svc, probes) = services("lumen");
    let (mut c, _t) = start(lumen(), svc, loopback_conn(), env());
    c.reply().await;
    c.cmd("USER alice").await;
    c.cmd("PASS wonderland").await;
    c.cmd("CWD Public").await;
    let r = c.cmd("PASV").await;
    // The persona leaks a fixed internal address; the port is the real listener's.
    assert!(r.starts_with("227 Lumen passive (10,20,30,40,"), "{r}");
    let mut data = data_connect(pasv_port(&r)).await;
    c.send(b"STOR upload.dat\r\n").await;
    // Preliminary reply before the connection is accepted.
    assert_eq!(c.reply().await, "125 Lumen: data open, receiving\r\n");
    data.write_all(&vec![7u8; 5000]).await.unwrap();
    drop(data);
    assert_eq!(c.reply().await, "226 Lumen: transfer complete\r\n");
    let outcome = probes
        .kinds()
        .into_iter()
        .find_map(|k| match k {
            FtpEventKind::Upload { outcome, .. } => Some(outcome),
            _ => None,
        })
        .unwrap();
    assert_eq!((outcome.size, outcome.stored), (5000, 1024));
    assert!(outcome.truncated && outcome.complete);
    c.send(b"TYPE I\r\n").await;
    c.reply().await;
    assert_eq!(c.cmd("SIZE upload.dat").await, "213 1024\r\n");
}

#[tokio::test]
async fn ascii_upload_converts_crlf() {
    let (mut c, _t, probes) = alice().await;
    let port = epsv_port(&c.cmd("EPSV").await);
    let mut data = data_connect(port).await;
    c.cmd("STOR t.txt").await;
    data.write_all(b"a\r\nb\r").await.unwrap();
    data.write_all(b"\nc\r").await.unwrap();
    drop(data);
    c.reply().await;
    c.cmd("TYPE I").await;
    assert_eq!(c.cmd("SIZE t.txt").await, "213 6\r\n");
    // The sink keeps the wire bytes.
    assert_eq!(probes.sink.uploads()[0].data, b"a\r\nb\r\nc\r");
}

#[tokio::test]
async fn stou_and_appe() {
    let (mut c, _t, probes) = alice().await;
    let port = epsv_port(&c.cmd("EPSV").await);
    let mut data = data_connect(port).await;
    let r = c.cmd("STOU").await;
    assert!(
        r.starts_with("150 FILE: kst") && r.len() == "150 FILE: kst123456\r\n".len(),
        "{r}"
    );
    let name = r.trim_end().trim_start_matches("150 FILE: ").to_owned();
    data.write_all(b"abc").await.unwrap();
    drop(data);
    assert_eq!(
        c.reply().await,
        format!("226 Kestrel: stored as {name}\r\n")
    );

    let port = epsv_port(&c.cmd("EPSV").await);
    let mut data = data_connect(port).await;
    assert_eq!(
        c.cmd(&format!("APPE {name}")).await,
        "150 Kestrel: appending\r\n"
    );
    data.write_all(b"def").await.unwrap();
    drop(data);
    assert_eq!(c.reply().await, "226 Kestrel: appended 3 bytes\r\n");
    c.cmd("TYPE I").await;
    assert_eq!(c.cmd(&format!("SIZE {name}")).await, "213 6\r\n");
    let modes: Vec<WriteMode> = probes
        .kinds()
        .into_iter()
        .filter_map(|k| match k {
            FtpEventKind::Upload { mode, .. } => Some(mode),
            _ => None,
        })
        .collect();
    assert_eq!(modes, vec![WriteMode::Unique, WriteMode::Append]);
}

#[tokio::test]
async fn anonymous_upload_only_in_incoming() {
    let (mut c, _t, _p) = anonymous().await;
    c.cmd("PASV").await;
    assert_eq!(
        c.cmd("STOR /pub/x.bin").await,
        "550 Kestrel: not allowed\r\n"
    );
    let port = pasv_port(&c.cmd("PASV").await);
    let mut data = data_connect(port).await;
    assert_eq!(
        c.cmd("STOR /incoming/x.bin").await,
        "150 Kestrel: go ahead\r\n"
    );
    data.write_all(b"payload").await.unwrap();
    drop(data);
    assert_eq!(c.reply().await, "226 Kestrel: stored 7 bytes\r\n");
}

#[tokio::test]
async fn abor_interrupts_a_download() {
    let (mut c, _t, probes) = anonymous().await;
    c.cmd("TYPE I").await;
    let port = epsv_port(&c.cmd("EPSV").await);
    let mut data = data_connect(port).await;
    assert_eq!(
        c.cmd("RETR /pub/big.iso").await,
        "150 Kestrel: sending big.iso (67108864 bytes)\r\n"
    );
    // Read a little, then abort while the server is blocked on a full socket.
    let mut first = vec![0u8; 9];
    data.read_exact(&mut first).await.unwrap();
    assert_eq!(&first, b"ISO-9660 ");
    tokio::time::sleep(Duration::from_millis(200)).await;
    c.send(b"\xff\xf4\xff\xf2ABOR\r\n").await;
    assert_eq!(c.reply().await, "426 Kestrel: transfer aborted\r\n");
    assert_eq!(c.reply().await, "226 Kestrel: abort done\r\n");
    drop(data);
    assert_eq!(c.cmd("NOOP").await, "200 Kestrel: still here\r\n");
    let kinds = probes.kinds();
    let dl = kinds
        .iter()
        .find_map(|k| match k {
            FtpEventKind::Download {
                bytes, complete, ..
            } => Some((*bytes, *complete)),
            _ => None,
        })
        .unwrap();
    assert!(!dl.1 && dl.0 < 67_108_864);
    // ABOR is reported as its own command, after RETR.
    let verbs: Vec<String> = kinds
        .iter()
        .filter_map(|k| match k {
            FtpEventKind::Command { verb, .. } => Some(verb.clone()),
            _ => None,
        })
        .collect();
    let retr = verbs.iter().position(|v| v == "RETR").unwrap();
    assert_eq!(verbs[retr + 1], "ABOR");
}

#[tokio::test]
async fn other_commands_wait_for_the_transfer() {
    let (mut c, _t, _p) = anonymous().await;
    let port = epsv_port(&c.cmd("EPSV").await);
    let data = data_connect(port).await;
    c.send(b"RETR /pub/firmware.bin\r\nNOOP\r\n").await;
    assert!(c.reply().await.starts_with("150 "));
    let body = read_all(data).await;
    assert_eq!(body.len(), 10_000);
    assert!(c.reply().await.starts_with("226 "));
    assert_eq!(c.reply().await, "200 Kestrel: still here\r\n");
}

#[tokio::test]
async fn data_connection_from_another_host_is_refused() {
    let (svc, probes) = services("kestrel");
    // The control connection claims to come from 203.0.113.57; the data connection comes from
    // loopback.
    let (mut c, _t) = start(kestrel(), svc, ConnInfo::for_test(), env());
    c.reply().await;
    login_alice(&mut c).await;
    let port = pasv_port(&c.cmd("PASV").await);
    let _data = data_connect(port).await;
    assert_eq!(
        c.cmd("LIST").await,
        "425 Kestrel: data connection from wrong host\r\n"
    );
    let kinds = probes.kinds();
    assert!(kinds.iter().any(|k| matches!(
        k,
        FtpEventKind::Anomaly {
            kind: AnomalyKind::DataPeerMismatch,
            ..
        }
    )));
    assert!(kinds.iter().any(|k| matches!(
        k,
        FtpEventKind::DataConnection {
            outcome: DataOutcome::BadPeer,
            ..
        }
    )));
}

#[tokio::test]
async fn peer_check_can_be_disabled() {
    let mut p = persona("kestrel");
    p.passive.check_peer = false;
    let (svc, _probes) = services("kestrel");
    let (mut c, _t) = start(Arc::new(p), svc, ConnInfo::for_test(), env());
    c.reply().await;
    login_alice(&mut c).await;
    let port = pasv_port(&c.cmd("PASV").await);
    let data = data_connect(port).await;
    assert_eq!(c.cmd("LIST").await, "150 Kestrel: listing follows\r\n");
    read_all(data).await;
    assert_eq!(c.reply().await, "226 Kestrel: listing done\r\n");
}

#[tokio::test]
async fn data_connect_timeout() {
    let mut p = persona("kestrel");
    p.timeouts.data_connect_secs = 1;
    let (svc, probes) = services("kestrel");
    let (mut c, _t) = start(Arc::new(p), svc, loopback_conn(), env());
    c.reply().await;
    login_alice(&mut c).await;
    c.cmd("PASV").await;
    assert_eq!(
        c.cmd("LIST").await,
        "425 Kestrel: cannot open data connection\r\n"
    );
    assert!(probes.kinds().iter().any(|k| matches!(
        k,
        FtpEventKind::DataConnection {
            outcome: DataOutcome::Timeout,
            ..
        }
    )));
}

#[tokio::test]
async fn active_mode_through_an_allowing_provider() {
    let (svc, probes) = services("kestrel");
    let svc = svc.with_data_channels(Arc::new(LoopbackActive));
    let (mut c, _t) = start(kestrel(), svc, loopback_conn(), env());
    c.reply().await;
    login_alice(&mut c).await;
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    assert_eq!(
        c.cmd(&format!("PORT 127,0,0,1,{},{}", port / 256, port % 256))
            .await,
        "200 Kestrel: PORT ok\r\n"
    );
    c.send(b"RETR notes.txt\r\n").await;
    let (s, _) = l.accept().await.unwrap();
    assert!(c.reply().await.starts_with("150 "));
    assert_eq!(read_all(s).await, b"line one\r\nline two\r\n");
    assert_eq!(c.reply().await, "226 Kestrel: sent 18 bytes\r\n");
    assert!(probes.kinds().iter().any(|k| matches!(
        k,
        FtpEventKind::ActiveTarget {
            foreign: false,
            accepted: true,
            ..
        }
    )));
}

#[tokio::test]
async fn lumen_mlsd_and_dos_listing() {
    let (svc, _probes) = services("lumen");
    let (mut c, _t) = start(lumen(), svc, loopback_conn(), env());
    c.reply().await;
    c.cmd("USER alice").await;
    c.cmd("PASS wonderland").await;
    let port = pasv_port(&c.cmd("PASV").await);
    let data = data_connect(port).await;
    c.send(b"MLSD /Public\r\n").await;
    assert_eq!(c.reply().await, "150 Lumen: opening data for MLSD\r\n");
    let body = String::from_utf8(read_all(data).await).unwrap();
    assert_eq!(c.reply().await, "226 Lumen: MLSD complete\r\n");
    assert_eq!(
        body,
        "Type=cdir;Modify=20251224183000;Perm=elcmpf; .\r\n\
         Type=dir;Modify=20251224183000;Perm=elcmpf; Photos\r\n\
         Type=file;Size=21;Modify=20251224183000;Perm=rwadf; ReadMe.TXT\r\n\
         Type=file;Size=3000;Modify=20251224183000;Perm=rwadf; backup.zip\r\n"
    );
    // The data connection is checked before the path.
    assert_eq!(
        c.cmd("MLSD /Public/backup.zip").await,
        "425 Lumen: no data connection\r\n"
    );
    c.cmd("PASV").await;
    assert_eq!(
        c.cmd("MLSD /Public/backup.zip").await,
        "501 Lumen: not a folder\r\n"
    );

    let port = pasv_port(&c.cmd("PASV").await);
    let data = data_connect(port).await;
    // `-la` is ignored by this persona's flag rule.
    c.send(b"LIST -la /\r\n").await;
    assert_eq!(c.reply().await, "125 Lumen: data open, sending list\r\n");
    let body = String::from_utf8(read_all(data).await).unwrap();
    c.reply().await;
    assert_eq!(
        body,
        "03-01-24  12:59AM          <DIR> Admin\r\n\
         12-24-25  07:30PM          <DIR> Public\r\n"
    );
    c.cmd("PASV").await;
    assert_eq!(
        c.cmd("LIST /nowhere").await,
        "550 Lumen: path not found\r\n"
    );
}

#[tokio::test]
async fn client_closing_control_during_upload_still_captures_it() {
    let (mut c, task, probes) = alice().await;
    let port = epsv_port(&c.cmd("EPSV").await);
    let mut data = data_connect(port).await;
    c.cmd("STOR fire-and-forget.sh").await;
    drop(c);
    data.write_all(b"#!/bin/sh\necho pwned\n").await.unwrap();
    drop(data);
    let summary = task.await.unwrap().unwrap();
    assert_eq!(summary.end_reason, EndReason::ClientClosed);
    assert_eq!(summary.uploads, 1);
    assert_eq!(probes.sink.uploads()[0].data, b"#!/bin/sh\necho pwned\n");
}

#[tokio::test]
async fn abor_pipelined_behind_retr_is_honoured() {
    let (mut c, _t, _p) = anonymous().await;
    c.cmd("TYPE I").await;
    let port = epsv_port(&c.cmd("EPSV").await);
    let _data = data_connect(port).await;
    c.send(b"RETR /pub/big.iso\r\nABOR\r\n").await;
    assert!(c.reply().await.starts_with("150 "));
    assert_eq!(c.reply().await, "426 Kestrel: transfer aborted\r\n");
    assert_eq!(c.reply().await, "226 Kestrel: abort done\r\n");
    assert_eq!(c.cmd("NOOP").await, "200 Kestrel: still here\r\n");
}
