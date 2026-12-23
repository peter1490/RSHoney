//! TCP signatures against p0f 3.09b's own reading of the same packets.
//!
//! Captured on 2026-12-21 by the p0f scenario of `rsh-netstack/examples/linux_lab` (Linux
//! 7.2, p0f 3.09b in a private network namespace): one SYN of the Linux kernel, the SYN-ACK
//! of the userspace stack, and 21 SYN-ACKs crafted to reach each quirk and window form. The
//! signature of each line is p0f's `raw_sig`, not computed by this crate.

use rsh_fingerprint::FingerprintKind;
use rsh_fingerprint::tcp::{syn_ack_fingerprint, tcp_fingerprint};

const LINUX_SYN: (&str, &str) = (
    "4500003ceaf240004006e7420a422a010a422a02c350005002ea6c6d00000000a002faf010c90000020405b40402080a5acf45f5000000000103030a",
    "4:64+0:0:1460:mss*44,10:mss,sok,ts,nop,ws:df,id+:0",
);

/// `(what, packet, p0f raw_sig)`.
const SYN_ACKS: &[(&str, &str, &str)] = &[
    (
        "the stack's own",
        "4500003c10004000800682350a422a020a422a010050c350f520ecf702ea6c6ea012200013590000020405b4010303080402080a6c1f8a195acf45f5",
        "4:128+0:0:1460:8192,8:mss,nop,ws,sok,ts:df,id+:0",
    ),
    (
        "multiple of the MSS",
        "45000034000040004006d23d0a422a020a422a010050c351f521e6f73da16cb4801272104a590000020405b40101040201030307",
        "4:64+0:0:1460:mss*20,7:mss,nop,nop,sok,nop,ws:df:0",
    ),
    (
        "with timestamps",
        "4500003c000040004006d2350a422a020a422a010050c352f522e0f78bcdbf02a0123890be450000020405b40402080a010203040000000001030307",
        "4:64+0:0:1460:mss*10,7:mss,sok,ts,nop,ws:df:0",
    ),
    (
        "multiple of MSS 1460 beside timestamps",
        "4500003c000040004006d2350a422a020a422a010050c353f523daf7440f0ae5a0127210869f0000020405b40402080a010203040000000001030307",
        "4:64+0:0:1460:mss*20,7:mss,sok,ts,nop,ws:df:0",
    ),
    (
        "multiple of the MTU",
        "45000034000040004006d23d0a422a020a422a010050c354f524d4f74bc49b14801217707a700000020405b40101040201030307",
        "4:64+0:0:1460:mtu*4,7:mss,nop,nop,sok,nop,ws:df:0",
    ),
    (
        "small MSS, multiple of MSS + 40",
        "4500002c000040004006d2450a422a020a422a010050c355f525cef7b918c9e2601214f01081000002040514",
        "4:64+0:0:1300:mtu*4,0:mss:df:0",
    ),
    (
        "small MSS, Ethernet multiple",
        "4500002c000040004006d2450a422a020a422a010050c356f526c8f70f1c7dcd60120b681915000002040218",
        "4:64+0:0:536:mss*2,0:mss:df:0",
    ),
    (
        "plain window",
        "45000034000040004006d23d0a422a020a422a010050c357f527c2f750397e55801220009c240000020405b40101040201030307",
        "4:64+0:0:1460:8192,7:mss,nop,nop,sok,nop,ws:df:0",
    ),
    (
        "no options",
        "45000028000040004006d2490a422a020a422a010050c358f528bcf7945fef99501210003d890000",
        "4:64+0:0:0:4096,0::df:0",
    ),
    (
        "end of options with padding",
        "45000030000040004006d2410a422a020a422a010050c359f529b6f7d130cb6070127210a11e0000020405b400000000",
        "4:64+0:0:1460:mss*20,0:mss,eol+3:df:0",
    ),
    (
        "data after the end of options",
        "45000030000040004006d2410a422a020a422a010050c35af52ab0f7ef00d2167012721079840000020405b400090909",
        "4:64+0:0:1460:mss*20,0:mss,eol+3:df,opt+:0",
    ),
    (
        "unknown option",
        "45000030000040004006d2410a422a020a422a010050c35bf52baaf792305dcc701272105aa80000020405b4fe040102",
        "4:64+0:0:1460:mss*20,0:mss,?254:df:0",
    ),
    (
        "large window scale",
        "45000030000040004006d2410a422a020a422a010050c35cf52ca4f723889f9470127210887b0000020405b40103030f",
        "4:64+0:0:1460:mss*20,15:mss,nop,ws:df,exws:0",
    ),
    (
        "IP ID set with DF",
        "45000034004d40004006d1f00a422a020a422a010050c35df52d9ef72f6bff89801272100da20000020405b40101040201030307",
        "4:64+0:0:1460:mss*20,7:mss,nop,nop,sok,nop,ws:df,id+:0",
    ),
    (
        "no DF, no IP ID",
        "45000034000000004006123e0a422a020a422a010050c35ef52e98f7259d5f9380127210bd640000020405b40101040201030307",
        "4:64+0:0:1460:mss*20,7:mss,nop,nop,sok,nop,ws:id-:0",
    ),
    (
        "no DF, IP ID",
        "45000034004d0000400611f10a422a020a422a010050c35ff52f92f75fe8dcd9801272100bd10000020405b40101040201030307",
        "4:64+0:0:1460:mss*20,7:mss,nop,nop,sok,nop,ws::0",
    ),
    (
        "ECN accepted",
        "45000034000040004006d23d0a422a020a422a010050c360f5308cf7015023f780527210290a0000020405b40101040201030307",
        "4:64+0:0:1460:mss*20,7:mss,nop,nop,sok,nop,ws:df,ecn:0",
    ),
    (
        "ECN-capable IP header",
        "45020034000040004006d23b0a422a020a422a010050c361f53186f781e81d7580127210b5310000020405b40101040201030307",
        "4:64+0:0:1460:mss*20,7:mss,nop,nop,sok,nop,ws:df,ecn:0",
    ),
    (
        "PSH",
        "45000034000040004006d23d0a422a020a422a010050c362f53280f76952660d801a72108b250000020405b40101040201030307",
        "4:64+0:0:1460:mss*20,7:mss,nop,nop,sok,nop,ws:df,pushf+:0",
    ),
    (
        "urgent pointer without URG",
        "45000034000040004006d23d0a422a020a422a010050c363f5337af717fcecc0801272105bc90005020405b40101040201030307",
        "4:64+0:0:1460:mss*20,7:mss,nop,nop,sok,nop,ws:df,uptr+:0",
    ),
    (
        "URG",
        "45000034000040004006d23d0a422a020a422a010050c364f53474f7319ffa49803272103a7b0005020405b40101040201030307",
        "4:64+0:0:1460:mss*20,7:mss,nop,nop,sok,nop,ws:df,urgf+:0",
    ),
    (
        "zero own timestamp",
        "45000038000040004006d2390a422a020a422a010050c365f5356ef7440db45d90127210641a0000020405b40101080a0000000000000000",
        "4:64+0:0:1460:mss*20,0:mss,nop,nop,ts:df,ts1-:0",
    ),
];

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("hex")
}

#[test]
fn a_linux_syn_reads_as_p0f_reads_it() {
    let f = tcp_fingerprint(&unhex(LINUX_SYN.0)).expect("syn");
    assert_eq!(f.kind, FingerprintKind::TcpSyn);
    assert_eq!(f.raw_string.as_deref(), Some(LINUX_SYN.1));
}

#[test]
fn syn_acks_read_as_p0f_reads_them() {
    let syn = unhex(LINUX_SYN.0);
    let mut differences = Vec::new();
    for (what, packet, p0f) in SYN_ACKS {
        let f = syn_ack_fingerprint(&unhex(packet), Some(&syn)).expect(what);
        assert_eq!(f.kind, FingerprintKind::TcpSynAck);
        if f.raw_string.as_deref() != Some(p0f) {
            differences.push(format!("{what}: {:?}, p0f {p0f}", f.raw_string));
        }
    }
    assert!(differences.is_empty(), "{differences:#?}");
}

#[test]
fn the_syn_ack_function_takes_only_a_syn_ack_and_its_syn() {
    let syn = unhex(LINUX_SYN.0);
    let syn_ack = unhex(SYN_ACKS[0].1);
    assert!(syn_ack_fingerprint(&syn, None).is_err(), "a SYN");
    assert!(
        syn_ack_fingerprint(&syn_ack, Some(&syn_ack)).is_err(),
        "a SYN-ACK is no SYN"
    );
    assert!(syn_ack_fingerprint(&syn_ack, Some(&syn[..10])).is_err());
    assert!(syn_ack_fingerprint(&syn_ack, None).is_ok());
}
