//! Parity with ProFTPD 1.3.8c as packaged by Debian 13 (lab reference `proftpd-1.3.8c`),
//! with mod_copy, mod_site_misc and mod_tls.
//!
//! The conversations in `tests/fixtures/captured-proftpd-1.3.8c/scenarios.yaml` were run
//! against the reference with `examples/lab_scenarios.rs`; what the client observed is checked
//! in as `transcripts.json` (normalised: client address, passive ports, the reference's
//! `unique` fact and the dates of files made during the capture masked). Here the same runner
//! drives the engine, configured with the captured persona and filesystem, over an in-memory
//! network with tokio's paused clock, and every scenario must produce the same bytes, in the
//! same order, with the same connection ends.
//!
//! `live_recapture` re-runs the scenarios against a running reference; it is opt-in
//! (`RSH_FTP_LIVE=1`) and skips without the reference.

#[path = "parity/engine.rs"]
mod engine;
#[path = "parity/mem.rs"]
mod mem;
#[path = "parity/net.rs"]
mod net;
#[path = "parity/scenario.rs"]
mod scenario;

use std::net::SocketAddr;
use std::sync::Arc;

use engine::{SNI, fixtures, persona_at, seed_at};
use mem::MemTransport;
use rsh_proto_ftp::{MemoryFs, OverlayFs, OverlayLimits};

/// 2026-12-24T04:46:25Z, the start of the capture.
const CAPTURE_TIME: u64 = 1_798_087_585;

/// The lab gateway's address: the reference saw every client as this.
const OWN_IP: &str = "10.231.29.2";

fn dir() -> std::path::PathBuf {
    fixtures("captured-proftpd-1.3.8c")
}

/// The captured persona over a writable tree. The scenarios share one tree, in order, as they
/// did on the reference.
fn server() -> MemTransport {
    server_with(persona_at(&dir().join("persona.yaml")))
}

fn server_with(persona: rsh_proto_ftp::FtpPersona) -> MemTransport {
    let base = MemoryFs::from_seed(&seed_at(&dir().join("fs.yaml"))).expect("seed builds");
    let fs = OverlayFs::new(Arc::new(base), OverlayLimits::default());
    MemTransport::over(persona, Arc::new(fs), OWN_IP, CAPTURE_TIME)
}

/// Under a second on both sides, or within 1.1 s plus 1 %: the reference's failed-login delay
/// varies by about a second between repetitions; its time limits are exact to the second.
fn timing_ok(reference_ms: u64, candidate_ms: u64) -> bool {
    if reference_ms < 1000 {
        return candidate_ms < 1000;
    }
    reference_ms.abs_diff(candidate_ms) <= 1100 + reference_ms / 100
}

#[tokio::test(start_paused = true)]
async fn replays_reference_conversations() {
    let only = std::env::var("RSH_FTP_SCENARIO").ok();
    let file = scenario::load_scenarios(&dir().join("scenarios.yaml"));
    let reference = scenario::load_transcripts(&dir().join("transcripts.json"));
    let target = scenario::Target {
        own_ip: OWN_IP.to_owned(),
    };
    let transport = server();
    let mut failures = Vec::new();
    let mut compared = 0;
    for s in &file.scenarios {
        if only.as_deref().is_some_and(|id| id != s.id) {
            continue;
        }
        let Some(r) = reference.get(&s.id) else {
            failures.push(format!("{}: no reference transcript", s.id));
            continue;
        };
        compared += 1;
        let c = scenario::run(s, &transport, &target).await;
        let rn = scenario::normalise(r, s, OWN_IP);
        let cn = scenario::normalise(&c, s, OWN_IP);
        for d in scenario::compare(&rn, &cn) {
            failures.push(format!("{}: {d}", s.id));
        }
        for (re, ce) in r.events.iter().zip(&c.events) {
            if re.step == ce.step && !timing_ok(re.ms, ce.ms) {
                failures.push(format!(
                    "{}: step {} took {} ms, reference {} ms",
                    s.id, re.step, ce.ms, re.ms
                ));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} difference(s) in {compared} scenario(s):\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert!(only.is_some() || compared >= 78, "{compared}");
}

/// Re-runs every quick scenario against a running reference and compares it with the
/// checked-in transcripts. Opt-in: `RSH_FTP_LIVE=1`, right after `lab/up.sh proftpd-1.3.8c`
/// (the scenarios write to the tree, so a used reference answers differently).
#[tokio::test]
async fn live_recapture() {
    if std::env::var("RSH_FTP_LIVE").as_deref() != Ok("1") {
        eprintln!("SKIPPED: set RSH_FTP_LIVE=1 to re-capture from the lab reference");
        return;
    }
    let addr: SocketAddr = "127.0.0.1:18290".parse().expect("address");
    if tokio::net::TcpStream::connect(addr).await.is_err() {
        eprintln!("SKIPPED: the proftpd-1.3.8c reference is not up (lab/up.sh proftpd-1.3.8c)");
        return;
    }
    let file = scenario::load_scenarios(&dir().join("scenarios.yaml"));
    let reference = scenario::load_transcripts(&dir().join("transcripts.json"));
    let transport = net::TcpTransport {
        addr,
        tls: net::TlsClient::new(SNI),
    };
    let target = scenario::Target {
        own_ip: OWN_IP.to_owned(),
    };
    let mut failures = Vec::new();
    for s in file.scenarios.iter().filter(|s| !s.slow) {
        let Some(r) = reference.get(&s.id) else {
            continue;
        };
        let c = scenario::run(s, &transport, &target).await;
        let rn = scenario::normalise(r, s, OWN_IP);
        let cn = scenario::normalise(&c, s, OWN_IP);
        for d in scenario::compare(&rn, &cn) {
            failures.push(format!("{}: {d}", s.id));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

// ---------------------------------------------------------------------------------------------
// Hostile input against the captured persona (SITE operations, MFF, copies, wildcards)
// ---------------------------------------------------------------------------------------------

mod hostile {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    use proptest::prelude::*;
    use rsh_base::ConnInfo;
    use rsh_proto_ftp::serve_connection;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const VERBS: &[&str] = &[
        "SITE CPFR",
        "SITE CPTO",
        "SITE CHMOD",
        "SITE CHGRP",
        "SITE UTIME",
        "SITE MKDIR",
        "SITE RMDIR",
        "SITE SYMLINK",
        "SITE HELP",
        "MFF",
        "MFMT",
        "MLST",
        "OPTS MLST",
        "STAT",
        "LIST",
        "NLST",
        "MLSD",
        "RETR",
        "STOR",
        "APPE",
        "RNFR",
        "RNTO",
        "DELE",
        "MKD",
        "RMD",
        "CWD",
        "SIZE",
        "MDTM",
        "REST",
        "PASV",
        "HELP",
        "HOST",
        "LANG",
        "CCC",
        "AUTH",
        "RANG",
    ];

    fn arg() -> impl Strategy<Value = Vec<u8>> {
        prop_oneof![
            Just(Vec::new()),
            Just(b"reports".to_vec()),
            Just(b"reports reports/x".to_vec()),
            Just(b"/ /tmp/c".to_vec()),
            Just(b"/".to_vec()),
            Just(b"-laR /".to_vec()),
            Just(b"*/*/*".to_vec()),
            Just(b"[a-".to_vec()),
            Just(b"[!]*?".to_vec()),
            Just(b"modify=99999999999999;UNIX.mode=77777; reports".to_vec()),
            Just(b"UNIX.group=;=;;; .".to_vec()),
            Just(b"20250230999999 reports".to_vec()),
            Just(b"~/../../../..".to_vec()),
            Just(b"999999999999999999999999".to_vec()),
            proptest::collection::vec(any::<u8>(), 0..48),
        ]
    }

    fn session(lines: Vec<(&'static str, Vec<u8>)>) -> Vec<u8> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .expect("runtime");
        let mut input = b"USER jsmith\r\nPASS Northwind2026!\r\n".to_vec();
        for (verb, arg) in lines {
            input.extend_from_slice(verb.as_bytes());
            if !arg.is_empty() {
                input.push(b' ');
                input.extend_from_slice(&arg);
            }
            input.extend_from_slice(b"\r\n");
        }
        input.extend_from_slice(b"QUIT\r\n");
        rt.block_on(async move {
            let t = super::server();
            let (client, server) = tokio::io::duplex(1 << 16);
            let conn = ConnInfo {
                peer: t.client_addr(),
                local: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 21),
                ..ConnInfo::for_test()
            };
            let task = tokio::spawn(serve_connection(
                server,
                conn,
                Arc::clone(&t.persona),
                Arc::clone(&t.services) as Arc<dyn rsh_proto_ftp::FtpHandler>,
                Arc::clone(&t.env) as Arc<dyn rsh_base::Env>,
            ));
            let (mut rd, mut wr) = tokio::io::split(client);
            let reader = tokio::spawn(async move {
                let mut out = Vec::new();
                let _ = rd.read_to_end(&mut out).await;
                out
            });
            let _ = wr.write_all(&input).await;
            let _ = wr.shutdown().await;
            drop(wr);
            task.await.expect("no panic").expect("valid persona");
            reader.await.expect("reader")
        })
    }

    /// A reply that names a reason never stops at the colon before it.
    #[test]
    fn no_reply_ends_in_a_colon() {
        const ODD: &[&[u8]] = &[
            b"",
            b".",
            b"..",
            b"/",
            b"a\0b",
            b"x",
            b"~",
            b"~x",
            b"nosuch/x",
            b"reports/stock-2026-02.csv/x",
            b"/root",
            b"/etc/shadow",
            b"/proc/self/environ",
            b"*",
            b"-",
            b"|2|",
            b"\xff\xf4",
        ];
        const MORE: &[&str] = &[
            "PORT", "EPRT", "EPSV", "TYPE", "ABOR", "HELP", "OPTS", "SITE", "SITE FOO", "XRMD",
            "XMKD",
        ];
        for verb in VERBS.iter().chain(MORE) {
            // AUTH and CCC would change the protection of the conversation.
            if matches!(*verb, "AUTH" | "CCC") {
                continue;
            }
            let lines = ODD.iter().map(|a| (*verb, a.to_vec())).collect();
            let out = session(lines);
            for line in out.split(|&b| b == b'\n') {
                let line = line.strip_suffix(b"\r").unwrap_or(line);
                assert!(
                    !line.ends_with(b": "),
                    "{verb}: {:?}",
                    String::from_utf8_lossy(line)
                );
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

        #[test]
        fn logged_in_commands_with_hostile_arguments(
            lines in proptest::collection::vec(
                (proptest::sample::select(VERBS), arg()), 0..12),
        ) {
            let out = session(lines);
            prop_assert!(out.starts_with(b"220 ProFTPD Server (Debian) [127.0.0.1]\r\n"));
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Commands during a download. A replayed conversation cannot hold these: on the reference they
// depend on the data still being on its way. The replies are the ones probed on the reference
// (PROVENANCE.md, "Probes of transfers").
// ---------------------------------------------------------------------------------------------

mod during {
    use std::sync::Arc;

    use rsh_base::BoxedIo;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::scenario::Transport;

    /// Larger than what the in-memory data connection holds.
    const BIG: usize = 512 * 1024;

    struct Client {
        t: Arc<super::MemTransport>,
        ctl: Option<BoxedIo>,
        buf: Vec<u8>,
        private: bool,
    }

    impl Client {
        async fn login(private: bool) -> Self {
            let persona = super::persona_at(&super::dir().join("persona.yaml"));
            Self::with(persona, private).await
        }

        async fn with(persona: rsh_proto_ftp::FtpPersona, private: bool) -> Self {
            let t = Arc::new(super::server_with(persona));
            let mut c = Client {
                ctl: Some(t.control().await.expect("control")),
                t,
                buf: Vec::new(),
                private,
            };
            c.reply().await;
            if private {
                assert!(c.cmd("AUTH TLS").await.starts_with("234 "));
                let plain = c.ctl.take().expect("control");
                c.ctl = Some(c.t.tls(plain, true).await.expect("handshake"));
            }
            c.cmd("USER jsmith").await;
            assert!(c.cmd("PASS Northwind2026!").await.starts_with("230 "));
            if private {
                c.cmd("PBSZ 0").await;
                assert!(c.cmd("PROT P").await.starts_with("200 "));
            }
            c
        }

        async fn send(&mut self, line: &str) {
            let ctl = self.ctl.as_mut().expect("control");
            ctl.write_all(format!("{line}\r\n").as_bytes())
                .await
                .expect("send");
            ctl.flush().await.expect("flush");
        }

        /// The next whole reply.
        async fn reply(&mut self) -> String {
            loop {
                let text = String::from_utf8_lossy(&self.buf).into_owned();
                let code = text.get(..3).unwrap_or_default().to_owned();
                let mut end = 0;
                for line in text.split_inclusive("\r\n") {
                    end += line.len();
                    if line.ends_with("\r\n") && line.starts_with(&format!("{code} ")) {
                        self.buf.drain(..end);
                        return text[..end].to_owned();
                    }
                }
                let mut chunk = [0u8; 4096];
                let ctl = self.ctl.as_mut().expect("control");
                let n = ctl.read(&mut chunk).await.expect("read");
                assert_ne!(n, 0, "closed after {text:?}");
                self.buf.extend_from_slice(&chunk[..n]);
            }
        }

        async fn cmd(&mut self, line: &str) -> String {
            self.send(line).await;
            self.reply().await
        }

        /// `PASV`, connect, send `line`, and return the data connection and the reply.
        async fn transfer(&mut self, line: &str) -> (BoxedIo, String) {
            let pasv = self.cmd("PASV").await;
            let numbers: Vec<u16> = pasv
                .trim_end()
                .trim_end_matches(['.', ')'])
                .rsplit(',')
                .take(2)
                .map(|n| n.parse().expect("number"))
                .collect();
            let data = self
                .t
                .data(numbers[1] * 256 + numbers[0])
                .await
                .expect("data");
            let opening = self.cmd(line).await;
            assert!(opening.starts_with("150 "), "{opening}");
            let data = if self.private {
                self.t.tls(data, true).await.expect("data handshake")
            } else {
                data
            };
            (data, opening)
        }

        async fn upload_big(&mut self) {
            let (mut data, _) = self.transfer("STOR /tmp/big.bin").await;
            data.write_all(&vec![b'x'; BIG]).await.expect("upload");
            data.shutdown().await.expect("close");
            drop(data);
            assert_eq!(self.reply().await, "226 Transfer complete\r\n");
        }
    }

    /// Takes some of a download, so that the server writes on and looks at the control
    /// connection.
    async fn take(data: &mut BoxedIo, n: usize) {
        let mut buf = vec![0u8; n];
        data.read_exact(&mut buf).await.expect("data");
    }

    async fn drain(data: &mut BoxedIo) -> usize {
        let mut all = Vec::new();
        let _ = data.read_to_end(&mut all).await;
        all.len()
    }

    #[tokio::test(start_paused = true)]
    async fn an_ascii_download_answers_and_can_be_aborted() {
        let mut c = Client::login(false).await;
        c.upload_big().await;
        let (mut data, _) = c.transfer("RETR /tmp/big.bin").await;

        c.send("STAT").await;
        take(&mut data, 40_000).await;
        let stat = c.reply().await;
        let lines: Vec<&str> = stat.split("\r\n").collect();
        assert_eq!(lines[0], "211-Status of 'Debian'");
        assert_eq!(lines[3], " TYPE: ASCII, STRUcture: File, Mode: Stream");
        // The upload and what has gone out of the download.
        let total: usize = lines[4]
            .strip_prefix(" Total bytes transferred for session: ")
            .expect("total")
            .parse()
            .expect("number");
        let line = lines[6]
            .strip_prefix(" RETR /tmp/big.bin (524288/")
            .and_then(|l| l.strip_suffix(')'))
            .unwrap_or_else(|| panic!("{stat}"));
        let done: usize = line.parse().expect("number");
        assert!(done > 0 && done < BIG && total == BIG + done, "{stat}");
        assert!(
            lines[5].starts_with(" Passive data transfer from from 10.231.29.2 port "),
            "{stat}"
        );
        assert_eq!(lines[7], "211 End of status");

        for (command, expected) in [
            ("NOOP", "200 NOOP: data transfer in progress\r\n"),
            ("PASV", "450 PASV: data transfer in progress\r\n"),
            ("retr other", "450 RETR: data transfer in progress\r\n"),
            ("PWD", "257 \"/home/jsmith\" is the current directory\r\n"),
        ] {
            c.send(command).await;
            take(&mut data, 40_000).await;
            assert_eq!(c.reply().await, expected, "{command}");
        }
        c.send("ABOR").await;
        let moved = drain(&mut data).await;
        assert!(moved < BIG, "{moved}");
        assert_eq!(
            c.reply().await,
            "426 Transfer aborted. Data connection closed.\r\n"
        );
        assert_eq!(c.reply().await, "226 Abort successful\r\n");
    }

    #[tokio::test(start_paused = true)]
    async fn a_plain_binary_download_reads_nothing_until_it_is_done() {
        let mut c = Client::login(false).await;
        c.upload_big().await;
        c.cmd("TYPE I").await;
        let (mut data, _) = c.transfer("RETR /tmp/big.bin").await;
        c.send("ABOR").await;
        take(&mut data, 100_000).await;
        c.send("PWD").await;
        assert_eq!(drain(&mut data).await + 100_000, BIG);
        drop(data);
        assert_eq!(c.reply().await, "226 Transfer complete\r\n");
        assert_eq!(c.reply().await, "226 Abort successful\r\n");
        assert!(c.reply().await.starts_with("257 "));
    }

    #[tokio::test(start_paused = true)]
    async fn an_abort_over_a_protected_connection_is_answered_before_the_transfer() {
        let mut c = Client::login(true).await;
        c.cmd("TYPE I").await;
        c.upload_big().await;
        let (mut data, _) = c.transfer("RETR /tmp/big.bin").await;
        c.send("ABOR").await;
        let moved = drain(&mut data).await;
        assert!(moved < BIG, "{moved}");
        assert_eq!(c.reply().await, "226 Abort successful\r\n");
        assert_eq!(
            c.reply().await,
            "426 Transfer aborted. Data connection closed\r\n"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn quit_during_a_download_ends_the_session() {
        let mut c = Client::login(false).await;
        c.upload_big().await;
        let (mut data, _) = c.transfer("RETR /tmp/big.bin").await;
        c.send("QUIT").await;
        let moved = drain(&mut data).await;
        assert!(moved < BIG, "{moved}");
        assert_eq!(c.reply().await, "221 Goodbye.\r\n");
        let mut rest = Vec::new();
        let ctl = c.ctl.as_mut().expect("control");
        ctl.read_to_end(&mut rest).await.expect("closed");
        assert!(rest.is_empty(), "{rest:?}");
    }

    /// A line one byte too long, ended by a bare LF where that is accepted, is not taken
    /// during a transfer; it must not be looked at again and again. A watchdog thread, since a
    /// busy loop would keep the paused runtime from ever timing out.
    #[test]
    fn a_line_just_over_the_limit_does_not_spin() {
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .start_paused(true)
                .build()
                .expect("runtime");
            rt.block_on(async {
                let mut persona = super::persona_at(&super::dir().join("persona.yaml"));
                persona.wire.line_ending = rsh_proto_ftp::LineEnding::LfAccepted;
                let max = persona.limits.line_max;
                let mut c = Client::with(persona, false).await;
                let (mut data, _) = c.transfer("STOR /tmp/spin.bin").await;
                let mut line = vec![b'A'; max + 1];
                line.push(b'\n');
                let ctl = c.ctl.as_mut().expect("control");
                ctl.write_all(&line).await.expect("send");
                // Enough chunks for the whole line to be read between them.
                for _ in 0..16 {
                    data.write_all(b"abc").await.expect("data");
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                data.shutdown().await.expect("close");
                drop(data);
                assert_eq!(c.reply().await, "226 Transfer complete\r\n");
            });
            let _ = done.send(());
        });
        finished
            .recv_timeout(std::time::Duration::from_secs(60))
            .expect("the session went on");
    }

    /// Lines of any kind sent while data moves: no panic, and the session still ends.
    mod hostile {
        use proptest::prelude::*;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        use super::Client;

        fn line() -> impl Strategy<Value = Vec<u8>> {
            prop_oneof![
                proptest::sample::select(vec![
                    "STAT",
                    "ABOR",
                    "NOOP",
                    "QUIT",
                    "PASV",
                    "RETR x",
                    "STOR x",
                    "AUTH TLS",
                    "CCC",
                    "PASS secret",
                    "USER other",
                    "REST 9",
                    "TYPE I",
                    "SITE CPFR /",
                    "XYZZY",
                    "",
                    " ",
                    "\u{0}",
                ])
                .prop_map(|s| s.as_bytes().to_vec()),
                proptest::collection::vec(any::<u8>(), 0..40),
                (4090usize..4120).prop_map(|n| vec![b'A'; n]),
            ]
        }

        proptest! {
            #![proptest_config(ProptestConfig { cases: 48, ..ProptestConfig::default() })]

            #[test]
            fn during_an_upload(
                lines in proptest::collection::vec(line(), 0..10),
                upload in any::<bool>(),
                bare_lf_too in any::<bool>(),
            ) {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .start_paused(true)
                    .build()
                    .expect("runtime");
                rt.block_on(async move {
                    let dir = super::super::dir();
                    let mut persona = super::super::persona_at(&dir.join("persona.yaml"));
                    if bare_lf_too {
                        persona.wire.line_ending = rsh_proto_ftp::LineEnding::LfAccepted;
                    }
                    let mut c = Client::with(persona, false).await;
                    let verb = if upload { "STOR /tmp/h.bin" } else { "RETR /etc/passwd" };
                    let (data, _) = c.transfer(verb).await;
                    let (mut data_rd, mut data_wr) = tokio::io::split(data);
                    let ctl = c.ctl.take().expect("control");
                    let (mut rd, mut wr) = tokio::io::split(ctl);
                    let replies = tokio::spawn(async move {
                        let mut all = Vec::new();
                        let _ = rd.read_to_end(&mut all).await;
                        all.len()
                    });
                    let taken = tokio::spawn(async move {
                        let mut all = Vec::new();
                        if !upload {
                            let _ = data_rd.read_to_end(&mut all).await;
                        }
                        all.len()
                    });
                    for mut l in lines {
                        l.extend_from_slice(if bare_lf_too { b"\n" } else { b"\r\n" });
                        let _ = wr.write_all(&l).await;
                        if upload {
                            let _ = data_wr.write_all(&[b'y'; 100]).await;
                        }
                    }
                    let _ = data_wr.shutdown().await;
                    drop(data_wr);
                    let _ = wr.write_all(b"QUIT\r\n").await;
                    let _ = wr.shutdown().await;
                    drop(wr);
                    replies.await.expect("replies");
                    taken.await.expect("data");
                });
            }
        }
    }
}
