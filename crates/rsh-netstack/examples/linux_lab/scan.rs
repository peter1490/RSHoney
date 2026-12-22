//! Real OS-detection tools against the stack: `nmap -O` against `osprobe`, and `p0f` against
//! `osprobe::passive_signature`. Needs both tools in the container (`scripts/scan.Dockerfile`).

use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{Env, SystemEnv};
use rsh_netstack::osprobe::{self, ProbeTarget};
use rsh_netstack::surface::{PortSet, PortTable};
use rsh_netstack::wire::{ipv4, tcp};
use rsh_netstack::{HostConfig, NetPersona, Stack, StackConfig, Surface};

use crate::check;
use crate::support::*;

/// The test lines of nmap's `OS:` fingerprint block.
fn nmap_fingerprint(text: &str) -> Vec<(String, Vec<(String, String)>)> {
    let joined: String = text.lines().filter_map(|l| l.strip_prefix("OS:")).collect();
    let mut out = Vec::new();
    let mut rest = joined.as_str();
    while let Some(open) = rest.find('(') {
        let Some(close) = rest[open..].find(')') else {
            break;
        };
        let fields = rest[open + 1..open + close]
            .split('%')
            .filter_map(|kv| kv.split_once('='))
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        out.push((rest[..open].to_owned(), fields));
        rest = &rest[open + close + 1..];
    }
    out
}

/// What `osprobe` computes from the same persona on a stack of its own.
fn computed(lab: &Lab, persona: NetPersona) -> Result<osprobe::OsFingerprint> {
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let mut stack = Stack::new(
        StackConfig {
            hosts: vec![HostConfig {
                address: lab.decoy4.into(),
                persona: Arc::new(persona),
                surface: Surface {
                    tcp: PortTable {
                        open: PortSet::of(&[80]),
                        ..PortTable::default()
                    },
                    ..Surface::default()
                },
                uptime_at_origin: Duration::from_secs(5 * 86_400),
            }],
            limits: Default::default(),
        },
        env,
    )
    .map_err(|e| e.to_string())?;
    let target = ProbeTarget {
        src: lab.host4,
        dst: lab.decoy4,
        open_port: 80,
        closed_tcp_port: 1,
        closed_udp_port: 31_337,
        src_port_base: 40_000,
        ttl: 47,
        seq_base: 0x1000_0000,
        ack_base: 0x2000_0000,
        icmp_id: 0x0e0e,
    };
    let results = osprobe::run_against(&mut stack, &target, Duration::from_secs(10));
    Ok(osprobe::fingerprint(&results))
}

/// `nmap -O` of the decoy, compared field by field. `random_isn` personas draw fresh
/// sequence numbers, so their sequence statistics differ between two scans.
async fn nmap(n: u8, name: &'static str, random_isn: bool) -> Result<()> {
    let lab = lab(n, persona(name)).await?;
    let target = lab.decoy4.to_string();
    let out = tokio::task::spawn_blocking(move || {
        Command::new("nmap")
            .args([
                "-O",
                "-Pn",
                "-n",
                "-d",
                "-p",
                "80,1",
                "--max-retries",
                "2",
                &target,
            ])
            .output()
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| format!("nmap: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let theirs = nmap_fingerprint(&text);
    check!(!theirs.is_empty(), "nmap printed no fingerprint:\n{text}");
    let ours = computed(&lab, persona(name))?;
    let (mut compared, mut differences) = (0, Vec::new());
    for line in &ours.lines {
        let Some((_, fields)) = theirs.iter().find(|(l, _)| *l == line.name) else {
            differences.push(format!("nmap has no {} line", line.name));
            continue;
        };
        for (k, v) in &line.fields {
            if (random_isn && line.name == "SEQ" && matches!(k.as_str(), "SP" | "GCD" | "ISR"))
                || (line.name == "SCAN" && k == "CU")
            {
                continue;
            }
            let Some((_, tv)) = fields.iter().find(|(tk, _)| tk == k) else {
                continue;
            };
            let jitter = k == "ISR"
                && i64::from_str_radix(v, 16)
                    .ok()
                    .zip(i64::from_str_radix(tv, 16).ok())
                    .is_some_and(|(a, b)| (a - b).abs() <= 2);
            compared += 1;
            if v != tv && !jitter {
                differences.push(format!("{}.{k}: computed {v}, nmap {tv}", line.name));
            }
        }
    }
    println!("    {name}: {compared} fields compared with nmap");
    check!(differences.is_empty(), "{}", differences.join("; "));
    check!(compared >= 80, "only {compared} fields compared");
    Ok(())
}

/// A SYN-ACK to put in place of the stack's own.
struct Variant {
    name: &'static str,
    window: u16,
    options: &'static [u8],
    flags: u8,
    urgent: u16,
    df: bool,
    id: u16,
    tos: u8,
}

const BASE: Variant = Variant {
    name: "",
    window: 29_200,
    options: &[2, 4, 5, 0xb4, 1, 1, 4, 2, 1, 3, 3, 7],
    flags: 0x12,
    urgent: 0,
    df: true,
    id: 0,
    tos: 0,
};

/// MSS 1460, SACK permitted, timestamps, NOP, window scale 7.
const WITH_TS: &[u8] = &[
    2, 4, 5, 0xb4, 4, 2, 8, 10, 1, 2, 3, 4, 0, 0, 0, 0, 1, 3, 3, 7,
];

const VARIANTS: &[Variant] = &[
    Variant {
        name: "multiple of the MSS",
        ..BASE
    },
    Variant {
        name: "with timestamps",
        window: 14_480,
        options: WITH_TS,
        ..BASE
    },
    Variant {
        name: "multiple of MSS 1460 beside timestamps",
        window: 29_200,
        options: WITH_TS,
        ..BASE
    },
    Variant {
        name: "multiple of the MTU",
        window: 6_000,
        ..BASE
    },
    Variant {
        name: "small MSS, multiple of MSS + 40",
        window: 5_360,
        options: &[2, 4, 5, 0x14],
        ..BASE
    },
    Variant {
        name: "small MSS, Ethernet multiple",
        window: 2_920,
        options: &[2, 4, 2, 0x18],
        ..BASE
    },
    Variant {
        name: "plain window",
        window: 8_192,
        ..BASE
    },
    Variant {
        name: "no options",
        window: 4_096,
        options: &[],
        ..BASE
    },
    Variant {
        name: "end of options with padding",
        options: &[2, 4, 5, 0xb4, 0, 0, 0, 0],
        ..BASE
    },
    Variant {
        name: "data after the end of options",
        options: &[2, 4, 5, 0xb4, 0, 9, 9, 9],
        ..BASE
    },
    Variant {
        name: "unknown option",
        options: &[2, 4, 5, 0xb4, 254, 4, 1, 2],
        ..BASE
    },
    Variant {
        name: "large window scale",
        options: &[2, 4, 5, 0xb4, 1, 3, 3, 15],
        ..BASE
    },
    Variant {
        name: "IP ID set with DF",
        id: 77,
        ..BASE
    },
    Variant {
        name: "no DF, no IP ID",
        df: false,
        ..BASE
    },
    Variant {
        name: "no DF, IP ID",
        df: false,
        id: 77,
        ..BASE
    },
    Variant {
        name: "ECN accepted",
        flags: 0x52,
        ..BASE
    },
    Variant {
        name: "ECN-capable IP header",
        tos: 2,
        ..BASE
    },
    Variant {
        name: "PSH",
        flags: 0x1a,
        ..BASE
    },
    Variant {
        name: "urgent pointer without URG",
        urgent: 5,
        ..BASE
    },
    Variant {
        name: "URG",
        flags: 0x32,
        urgent: 5,
        ..BASE
    },
    Variant {
        name: "zero own timestamp",
        options: &[2, 4, 5, 0xb4, 1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0],
        ..BASE
    },
];

/// The `raw_sig` of each block of `kind` (`syn`, `syn+ack`) p0f printed, by client port.
fn p0f_signatures(report: &str, kind: &str) -> Vec<(u16, String)> {
    let kind = format!("({kind})");
    let mut out = Vec::new();
    let mut port = None;
    for line in report.lines() {
        if let Some(header) = line.strip_prefix(".-[ ") {
            port = header
                .contains(&kind)
                .then(|| {
                    header
                        .split(" -> ")
                        .next()?
                        .rsplit('/')
                        .next()?
                        .parse()
                        .ok()
                })
                .flatten();
        } else if let (Some(p), Some(sig)) = (port, line.strip_prefix("| raw_sig  = ")) {
            out.push((p, sig.trim().to_owned()));
        }
    }
    out
}

fn crafted(original: &[u8], v: &Variant) -> Option<Vec<u8>> {
    let ip = ipv4::parse(original).ok()?;
    let s = tcp::parse(ip.payload).ok()?;
    let mut options = v.options.to_vec();
    while !options.len().is_multiple_of(4) {
        options.push(0);
    }
    let segment = tcp::build(
        &tcp::TcpOut {
            src_port: s.header.src_port,
            dst_port: s.header.dst_port,
            seq: s.header.seq,
            ack: s.header.ack,
            x2: 0,
            flags: tcp::TcpFlags(v.flags),
            window: v.window,
            urgent: v.urgent,
            options: &options,
            payload: &[],
        },
        ip.header.src.into(),
        ip.header.dst.into(),
    );
    Some(ipv4::build(
        &ipv4::Ipv4Out {
            tos: v.tos,
            id: v.id,
            df: v.df,
            ttl: 64,
            protocol: 6,
            src: ip.header.src,
            dst: ip.header.dst,
        },
        &segment,
    ))
}

async fn p0f() -> Result<()> {
    let lab = lab(42, persona("alpha")).await?;
    let report = "/tmp/p0f.out";
    let file = std::fs::File::create(report).map_err(|e| e.to_string())?;
    let mut tool = Command::new("p0f")
        .args(["-i", "lab42"])
        .stdout(Stdio::from(file))
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("p0f: {e}"))?;
    tokio::time::sleep(Duration::from_millis(700)).await;
    let mut computed = Vec::new();
    let mut differences = Vec::new();
    let mut linux_syn: Option<Vec<u8>> = None;
    // The stack's own SYN-ACKs first (two personas are covered by the nmap runs), then one
    // connection per variant, its SYN-ACK replaced on the way to the kernel.
    for (i, v) in std::iter::once(None)
        .chain(VARIANTS.iter().map(Some))
        .enumerate()
    {
        let port = 50_000 + u16::try_from(i).unwrap_or(0);
        let sent: Arc<std::sync::Mutex<Option<Vec<u8>>>> = Arc::default();
        let keep = sent.clone();
        let tap = Arc::downgrade(&lab.tap);
        let syn: Arc<std::sync::Mutex<Option<Vec<u8>>>> = Arc::default();
        let keep_syn = syn.clone();
        lab.tap.set_rule(move |dir, pkt| {
            if dir == Dir::FromKernel
                && ipv4::parse(pkt).ok().is_some_and(|ip| {
                    tcp::parse(ip.payload).ok().is_some_and(|s| {
                        s.header.flags.0 & 0x12 == 0x02 && s.header.src_port == port
                    })
                })
                && let Ok(mut k) = keep_syn.lock()
            {
                k.get_or_insert_with(|| pkt.to_vec());
            }
            if dir != Dir::ToKernel || keep.lock().map_or(true, |k| k.is_some()) {
                return Verdict::Pass;
            }
            let syn_ack = ipv4::parse(pkt).ok().and_then(|ip| {
                let s = tcp::parse(ip.payload).ok()?;
                (s.header.flags.0 & 0x12 == 0x12 && s.header.dst_port == port).then_some(())
            });
            if syn_ack.is_none() {
                return Verdict::Pass;
            }
            let replacement = v.and_then(|v| crafted(pkt, v));
            if let Ok(mut k) = keep.lock() {
                *k = Some(replacement.clone().unwrap_or_else(|| pkt.to_vec()));
            }
            match (replacement, tap.upgrade()) {
                (Some(r), Some(tap)) => {
                    tap.to_kernel(r);
                    Verdict::Drop
                }
                _ => Verdict::Pass,
            }
        });
        let local: SocketAddr = (lab.host4, port).into();
        let remote = lab.v4(80);
        linux(move || {
            let s = socket2::Socket::new(
                socket2::Domain::IPV4,
                socket2::Type::STREAM,
                Some(socket2::Protocol::TCP),
            )?;
            s.bind(&local.into())?;
            // A SYN-ACK Linux refuses is still seen by p0f.
            let _ = s.connect_timeout(&remote.into(), Duration::from_millis(300));
            let _ = TcpStream::from(s).shutdown(std::net::Shutdown::Both);
            Ok(())
        })
        .await?;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let name = v.map_or("the stack's own", |v| v.name);
        let Some(packet) = sent.lock().ok().and_then(|s| s.clone()) else {
            differences.push(format!("{name}: no SYN-ACK seen"));
            continue;
        };
        if linux_syn.is_none() {
            linux_syn = syn.lock().ok().and_then(|s| s.clone());
        }
        let ours = osprobe::passive_signature(&packet).unwrap_or_default();
        computed.push((port, name, ours, packet));
    }
    // An orderly exit, so that everything p0f printed reaches the file.
    let _ = Command::new("kill")
        .args(["-INT", &tool.id().to_string()])
        .status();
    let _ = tool.wait();
    let text = std::fs::read_to_string(report).unwrap_or_default();
    let theirs = p0f_signatures(&text, "syn+ack");
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    // Each packet with p0f's own reading of it: the vectors of rsh-fingerprint's TCP test.
    if let Some((_, sig)) = p0f_signatures(&text, "syn").first()
        && let Some(syn) = &linux_syn
    {
        println!("    vector\tLinux SYN\t{}\t{sig}", hex(syn));
    }
    for (port, name, _, packet) in &computed {
        if let Some((_, t)) = theirs.iter().find(|(p, _)| p == port) {
            println!("    vector\t{name}\t{}\t{t}", hex(packet));
        }
    }
    let mut checked = 0;
    for (port, name, ours, _) in computed {
        match theirs.iter().find(|(p, _)| *p == port) {
            Some((_, t)) if *t == ours => checked += 1,
            Some((_, t)) => differences.push(format!("{name}: computed {ours}, p0f {t}")),
            None => println!("    p0f reported nothing for {name} (computed {ours})"),
        }
    }
    println!("    {checked} SYN-ACK signatures agree with p0f");
    check!(differences.is_empty(), "{}", differences.join("; "));
    check!(checked >= 15, "only {checked} signatures compared");
    Ok(())
}

pub async fn run_all() -> usize {
    let mut failures = 0;
    for (name, result) in [
        ("nmap_alpha", nmap(40, "alpha", false).await),
        ("nmap_beta", nmap(41, "beta", true).await),
        ("p0f", p0f().await),
    ] {
        match result {
            Ok(()) => println!("ok   {name}"),
            Err(e) => {
                println!("FAIL {name}: {e}");
                failures += 1;
            }
        }
    }
    failures
}
