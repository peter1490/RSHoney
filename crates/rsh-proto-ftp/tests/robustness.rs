//! Hostile input: arbitrary bytes before login, arbitrary command sequences after login, and a
//! table of malformed lines. The engine must never panic, must end every session, and must
//! only ever write well-formed replies.

mod common;

use std::sync::Arc;

use common::*;
use proptest::prelude::*;
use rsh_base::ConnInfo;
use rsh_proto_ftp::{
    EbcdicNewline, EbcdicType, EndReason, FtpPersona, LangReplies, NoDataChannels,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Feeds `chunks` to a fresh session (paused time), closes the write side, and returns
/// everything the server wrote and the end reason.
fn run_session(
    persona: Arc<FtpPersona>,
    prefix: &[u8],
    chunks: &[Vec<u8>],
) -> (Vec<u8>, EndReason) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    rt.block_on(async {
        let (svc, _probes) = services("kestrel");
        let svc = svc.with_data_channels(Arc::new(NoDataChannels));
        let (client, server) = tokio::io::duplex(1 << 16);
        let task = tokio::spawn(rsh_proto_ftp::serve_connection(
            server,
            ConnInfo::for_test(),
            persona,
            Arc::new(svc),
            env(),
        ));
        let (mut rd, mut wr) = tokio::io::split(client);
        let reader = tokio::spawn(async move {
            let mut out = Vec::new();
            let _ = rd.read_to_end(&mut out).await;
            out
        });
        let _ = wr.write_all(prefix).await;
        for c in chunks {
            if wr.write_all(c).await.is_err() {
                break;
            }
        }
        let _ = wr.shutdown().await;
        drop(wr);
        let summary = task.await.expect("no panic").expect("valid persona");
        let out = reader.await.unwrap();
        (out, summary.end_reason)
    })
}

/// Every byte written is part of a complete, well-formed reply, starting with the greeting.
fn assert_well_formed(out: &[u8]) {
    assert!(
        out.starts_with(b"220"),
        "no greeting: {:?}",
        String::from_utf8_lossy(out)
    );
    let mut rest = out;
    while !rest.is_empty() {
        let n = complete_reply(rest)
            .unwrap_or_else(|| panic!("incomplete reply: {:?}", String::from_utf8_lossy(rest)));
        let code: u16 = std::str::from_utf8(&rest[..3])
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| panic!("bad reply: {:?}", String::from_utf8_lossy(&rest[..n])));
        assert!((100..=599).contains(&code));
        rest = &rest[n..];
    }
}

fn chunked(bytes: Vec<u8>, sizes: Vec<usize>) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = bytes.as_slice();
    for s in sizes {
        if rest.is_empty() {
            break;
        }
        let n = s.clamp(1, rest.len());
        out.push(rest[..n].to_vec());
        rest = &rest[n..];
    }
    if !rest.is_empty() {
        out.push(rest.to_vec());
    }
    out
}

const VERBS: &[&str] = &[
    "USER", "PASS", "CWD", "CDUP", "PWD", "XPWD", "LIST", "NLST", "MLSD", "MLST", "RETR", "STOR",
    "APPE", "STOU", "DELE", "MKD", "RMD", "RNFR", "RNTO", "SIZE", "MDTM", "REST", "TYPE", "MODE",
    "STRU", "PORT", "EPRT", "PASV", "EPSV", "ABOR", "STAT", "SITE", "HELP", "FEAT", "OPTS", "NOOP",
    "SYST", "AUTH", "PBSZ", "PROT", "CCC", "ALLO", "ACCT", "REIN", "HOST", "CLNT", "LANG", "XYZZY",
];

/// Kestrel with every other representation of RFC 959 and `LANG` offered (invented replies).
fn representations() -> Arc<FtpPersona> {
    let ok = || serde_yaml_ng::from_str("{ code: 200, text: ok }").expect("reply");
    let mut p = (*kestrel()).clone();
    p.commands.mode_block = Some(ok());
    p.commands.mode_compressed = Some(ok());
    p.commands.stru_record = Some(ok());
    p.commands.type_ebcdic = Some(EbcdicType {
        reply: ok(),
        newline: EbcdicNewline::Lf,
    });
    p.commands.lang = Some(LangReplies {
        languages: vec!["en".to_owned()],
        ok: ok(),
        unsupported: ok(),
    });
    p.validate().expect("valid persona");
    Arc::new(p)
}

fn arg_strategy() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        Just(Vec::new()),
        Just(b"..".to_vec()),
        Just(b"../../../../etc/passwd".to_vec()),
        Just(b"..\\..\\windows".to_vec()),
        Just(b"%2e%2e/%2e%2e".to_vec()),
        Just(b"C:\\boot.ini".to_vec()),
        Just(b"-la".to_vec()),
        Just(b"ALL".to_vec()),
        Just(b"|1|192.0.2.1|25|".to_vec()),
        Just(b"|2|::1|0|".to_vec()),
        Just(b"127,0,0,1,0,21".to_vec()),
        Just(b"999,1,1,1,1,1".to_vec()),
        Just(b"18446744073709551616".to_vec()),
        Just(b"MLST type;size;".to_vec()),
        Just(b"UTF8 ON".to_vec()),
        Just(b"B".to_vec()),
        Just(b"C".to_vec()),
        Just(b"R".to_vec()),
        Just(b"E N".to_vec()),
        Just(b"en".to_vec()),
        Just(vec![b'A'; 2000]),
        proptest::collection::vec(any::<u8>(), 0..64),
    ]
}

fn line_strategy() -> impl Strategy<Value = Vec<u8>> {
    (
        proptest::sample::select(VERBS),
        any::<bool>(),
        arg_strategy(),
        prop_oneof![Just(&b"\r\n"[..]), Just(&b"\n"[..]), Just(&b"\r"[..])],
    )
        .prop_map(|(verb, lower, arg, eol)| {
            let mut l = if lower {
                verb.to_ascii_lowercase().into_bytes()
            } else {
                verb.as_bytes().to_vec()
            };
            if !arg.is_empty() {
                l.push(b' ');
                l.extend_from_slice(&arg);
            }
            l.extend_from_slice(eol);
            l
        })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 96, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_bytes_before_login(
        bytes in proptest::collection::vec(any::<u8>(), 0..3000),
        sizes in proptest::collection::vec(1usize..400, 0..16),
        lumen_persona in any::<bool>(),
    ) {
        let p = if lumen_persona { lumen() } else { kestrel() };
        let (out, _end) = run_session(p, b"", &chunked(bytes, sizes));
        assert_well_formed(&out);
    }

    #[test]
    fn telnet_and_line_noise(
        parts in proptest::collection::vec(
            prop_oneof![
                Just(vec![0xffu8, 0xf4, 0xff, 0xf2]),
                Just(vec![0xffu8, 0xfb, 0x01]),
                Just(vec![0xffu8, 0xfa, 0x18, 0x01]),
                Just(vec![0xffu8, 0xf0]),
                Just(vec![0xffu8, 0xff]),
                Just(vec![0xffu8]),
                Just(b"\r".to_vec()),
                Just(b"\n".to_vec()),
                Just(b"\0".to_vec()),
                Just(b"NOOP".to_vec()),
                Just(b"USER a".to_vec()),
            ],
            0..80,
        ),
        lumen_persona in any::<bool>(),
    ) {
        let p = if lumen_persona { lumen() } else { kestrel() };
        let bytes: Vec<u8> = parts.concat();
        let (out, _end) = run_session(p, b"", &[bytes]);
        assert_well_formed(&out);
    }

    #[test]
    fn arbitrary_commands_after_login(
        lines in proptest::collection::vec(line_strategy(), 0..40),
        which in 0..3,
    ) {
        let p = match which {
            0 => lumen(),
            1 => kestrel(),
            _ => representations(),
        };
        let (out, end) = run_session(p, b"USER alice\r\nPASS wonderland\r\n", &[lines.concat()]);
        assert_well_formed(&out);
        prop_assert!(!matches!(end, EndReason::Io { .. } | EndReason::WriteTimeout), "{end:?}");
    }
}

#[test]
fn hostile_line_table() {
    let lines: &[&[u8]] = &[
        b"\r\n",
        b" \r\n",
        b"    USER    \r\n",
        b"USER\r\n",
        b"PASS\r\n",
        b"USER a\0b\r\n",
        b"\xff\xff\xff\r\n",
        b"\xff\r\n",
        b"US\xffER x\r\n",
        b"CWD \r\n",
        b"PORT ,,,,,\r\n",
        b"PORT 1,2,3,4,256,1\r\n",
        b"EPRT ||||\r\n",
        b"EPRT |1|not-an-ip|21|\r\n",
        b"EPRT |2|1.2.3.4|21|\r\n",
        b"EPSV 99999999999999999999\r\n",
        b"REST 99999999999999999999999\r\n",
        b"TYPE\r\n",
        b"OPTS\r\n",
        b"SITE  \r\n",
        b"HELP \xff\xfe\r\n",
        b"STAT /../../..\r\n",
        b"RETR \r\n",
        b"QUIT\r\n",
    ];
    for persona in [kestrel(), lumen()] {
        let (out, end) = run_session(
            persona,
            b"USER alice\r\nPASS wonderland\r\n",
            &[lines.concat()],
        );
        assert_well_formed(&out);
        assert!(
            matches!(end, EndReason::Quit | EndReason::ClientClosed),
            "{end:?}"
        );
    }
}

#[test]
fn input_limit_ends_the_session() {
    let mut p = persona("kestrel");
    p.limits.max_session_input_bytes = 1000;
    let noops = b"NOOP\r\n".repeat(400);
    let (out, end) = run_session(Arc::new(p), b"", &[noops]);
    assert_well_formed(&out);
    assert_eq!(end, EndReason::InputLimit);
}
