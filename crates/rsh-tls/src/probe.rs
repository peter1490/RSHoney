//! JARM-style active probes: ten ClientHellos varying version, cipher order, GREASE, ALPN,
//! extension order and TLS 1.3 support, and a fingerprint string built from the ServerHello
//! each one draws.
//!
//! The probe set follows the structure of the published JARM method (ten hellos, the same
//! dimensions of variation) but is **not** byte-identical to the JARM tool, and the
//! fingerprint is not a JARM hash. It exists to check that a persona answers deterministically
//! and that persona changes show up on the wire; the lab replays the real tools against
//! reference and decoy for parity.

use rsh_base::Env;

use crate::codec::Writer;
use crate::codes::ext;
use crate::describe::describe_server_bytes;
pub use crate::flight::{
    ClientKeys, ClientShare, FirstFlight, read_first_flight, read_flight_keys,
};

/// How the probe's cipher list is ordered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CipherOrder {
    /// The full list in its base order.
    Forward,
    /// The full list reversed.
    Reverse,
    /// The second half of the list.
    TopHalf,
    /// The first half of the list.
    BottomHalf,
    /// From the middle outwards, alternating right and left.
    MiddleOut,
}

/// What the probe says about TLS 1.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VersionSupport {
    /// No `supported_versions` extension.
    None,
    /// `supported_versions` listing TLS 1.2 and below.
    Tls12,
    /// `supported_versions` listing TLS 1.3 and below, with a key share.
    Tls13,
}

/// One probe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeSpec {
    /// Probe name, for reports.
    pub name: &'static str,
    /// `ClientHello.legacy_version`.
    pub legacy_version: u16,
    /// Exclude TLS 1.3 suites from the cipher list.
    pub no_tls13_ciphers: bool,
    /// Order of the cipher list.
    pub cipher_order: CipherOrder,
    /// Add GREASE values (RFC 8701) to the lists and extensions.
    pub grease: bool,
    /// Offer only unusual ALPN protocols (no `http/1.1`, no `h2`).
    pub rare_alpn: bool,
    /// What the hello says about TLS 1.3.
    pub support: VersionSupport,
    /// Send the extensions in reverse order.
    pub reverse_extensions: bool,
}

/// The ten probes.
pub fn jarm_style_probes() -> Vec<ProbeSpec> {
    use CipherOrder::*;
    use VersionSupport as V;
    let p = |name,
             legacy_version,
             no_tls13_ciphers,
             cipher_order,
             grease,
             rare_alpn,
             support,
             reverse_extensions| ProbeSpec {
        name,
        legacy_version,
        no_tls13_ciphers,
        cipher_order,
        grease,
        rare_alpn,
        support,
        reverse_extensions,
    };
    vec![
        p(
            "tls12_forward",
            0x0303,
            false,
            Forward,
            false,
            false,
            V::Tls12,
            true,
        ),
        p(
            "tls12_reverse",
            0x0303,
            false,
            Reverse,
            false,
            false,
            V::Tls12,
            false,
        ),
        p(
            "tls12_top_half",
            0x0303,
            false,
            TopHalf,
            false,
            false,
            V::None,
            false,
        ),
        p(
            "tls12_bottom_half",
            0x0303,
            false,
            BottomHalf,
            false,
            true,
            V::None,
            false,
        ),
        p(
            "tls12_middle_out",
            0x0303,
            false,
            MiddleOut,
            true,
            true,
            V::None,
            true,
        ),
        p(
            "tls11_forward",
            0x0302,
            false,
            Forward,
            false,
            false,
            V::None,
            false,
        ),
        p(
            "tls13_middle_out",
            0x0303,
            false,
            MiddleOut,
            false,
            false,
            V::Tls13,
            true,
        ),
        p(
            "tls13_reverse",
            0x0303,
            false,
            Reverse,
            false,
            false,
            V::Tls13,
            false,
        ),
        p(
            "tls13_no_tls13_ciphers",
            0x0303,
            true,
            Forward,
            false,
            false,
            V::Tls13,
            false,
        ),
        p(
            "tls13_middle_out_grease",
            0x0303,
            false,
            MiddleOut,
            true,
            false,
            V::Tls13,
            true,
        ),
    ]
}

/// A broad cipher list (including suites this engine does not implement).
const ALL_CIPHERS: &[u16] = &[
    0x0016, 0x0033, 0x0067, 0xc09e, 0xc0a2, 0x009e, 0x0039, 0x006b, 0xc09f, 0xc0a3, 0x009f, 0x0045,
    0x00be, 0x0088, 0x00c4, 0x009a, 0xc008, 0xc009, 0xc023, 0xc0ac, 0xc0ae, 0xc02b, 0xc00a, 0xc024,
    0xc0ad, 0xc0af, 0xc02c, 0xc072, 0xc073, 0xcca9, 0x1302, 0x1301, 0xcc14, 0xc007, 0xc012, 0xc013,
    0xc027, 0xc02f, 0xc014, 0xc028, 0xc030, 0xc060, 0xc061, 0xc076, 0xc077, 0xcca8, 0x1305, 0x1304,
    0x1303, 0xcc13, 0xc011, 0x000a, 0x002f, 0x003c, 0xc09c, 0xc0a0, 0x009c, 0x0035, 0x003d, 0xc09d,
    0xc0a1, 0x009d, 0x0041, 0x00ba, 0x0084, 0x00c0, 0x0007, 0x0004, 0x0005,
];

const ALPN_COMMON: &[&str] = &[
    "http/0.9", "http/1.0", "http/1.1", "spdy/1", "spdy/2", "spdy/3", "h2", "h2c", "hq",
];
const ALPN_RARE: &[&str] = &[
    "http/0.9", "http/1.0", "spdy/1", "spdy/2", "spdy/3", "h2c", "hq",
];

fn order(list: &[u16], o: CipherOrder) -> Vec<u16> {
    let half = list.len() / 2;
    match o {
        CipherOrder::Forward => list.to_vec(),
        CipherOrder::Reverse => list.iter().rev().copied().collect(),
        CipherOrder::TopHalf => list.get(half..).unwrap_or(&[]).to_vec(),
        CipherOrder::BottomHalf => list.get(..half).unwrap_or(&[]).to_vec(),
        CipherOrder::MiddleOut => {
            let mut out = Vec::with_capacity(list.len());
            let mid = list.len() / 2;
            if let Some(m) = list.get(mid) {
                out.push(*m);
            }
            for i in 1..=mid {
                if let Some(v) = list.get(mid.saturating_add(i)) {
                    out.push(*v);
                }
                if let Some(v) = mid.checked_sub(i).and_then(|j| list.get(j)) {
                    out.push(*v);
                }
            }
            out
        }
    }
}

/// Builds the ClientHello record for `spec`, addressed to `host`, with randomness from `env`.
pub fn build_client_hello(spec: &ProbeSpec, host: &str, env: &dyn Env) -> Vec<u8> {
    let mut random = [0u8; 32];
    env.fill_random(&mut random);
    let mut session_id = [0u8; 32];
    env.fill_random(&mut session_id);
    let mut key = [0u8; 32];
    env.fill_random(&mut key);
    let grease = 0x0a0au16;

    let base: Vec<u16> = ALL_CIPHERS
        .iter()
        .copied()
        .filter(|c| !(spec.no_tls13_ciphers && (0x1301..=0x1305).contains(c)))
        .collect();
    let mut ciphers = order(&base, spec.cipher_order);
    if spec.grease {
        ciphers.insert(0, grease);
    }

    let mut exts: Vec<(u16, Vec<u8>)> = Vec::new();
    let mut w = Writer::new();
    w.vec16(|w| {
        w.u8(0).vec16(|w| {
            w.bytes(host.as_bytes());
        });
    });
    exts.push((ext::SERVER_NAME, w.finish().unwrap_or_default()));
    exts.push((ext::EXTENDED_MASTER_SECRET, Vec::new()));
    exts.push((ext::RENEGOTIATION_INFO, vec![0]));
    let mut w = Writer::new();
    w.vec16(|w| {
        if spec.grease {
            w.u16(grease);
        }
        for g in [29u16, 23, 24, 25] {
            w.u16(g);
        }
    });
    exts.push((ext::SUPPORTED_GROUPS, w.finish().unwrap_or_default()));
    exts.push((ext::EC_POINT_FORMATS, vec![1, 0]));
    exts.push((ext::SESSION_TICKET, Vec::new()));
    let alpns = if spec.rare_alpn {
        ALPN_RARE
    } else {
        ALPN_COMMON
    };
    let mut w = Writer::new();
    w.vec16(|w| {
        for a in alpns {
            w.vec8(|w| {
                w.bytes(a.as_bytes());
            });
        }
    });
    exts.push((ext::ALPN, w.finish().unwrap_or_default()));
    let mut w = Writer::new();
    w.vec16(|w| {
        for s in [
            0x0403u16, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
        ] {
            w.u16(s);
        }
    });
    exts.push((ext::SIGNATURE_ALGORITHMS, w.finish().unwrap_or_default()));
    match spec.support {
        VersionSupport::None => {}
        VersionSupport::Tls12 | VersionSupport::Tls13 => {
            if spec.support == VersionSupport::Tls13 {
                let mut w = Writer::new();
                w.vec16(|w| {
                    if spec.grease {
                        w.u16(grease).vec16(|w| {
                            w.u8(0);
                        });
                    }
                    w.u16(29).vec16(|w| {
                        w.bytes(&key);
                    });
                });
                exts.push((ext::KEY_SHARE, w.finish().unwrap_or_default()));
                exts.push((ext::PSK_KEY_EXCHANGE_MODES, vec![1, 1]));
            }
            let mut w = Writer::new();
            w.vec8(|w| {
                if spec.grease {
                    w.u16(grease);
                }
                if spec.support == VersionSupport::Tls13 {
                    w.u16(0x0304);
                }
                for v in [0x0303u16, 0x0302, 0x0301] {
                    w.u16(v);
                }
            });
            exts.push((ext::SUPPORTED_VERSIONS, w.finish().unwrap_or_default()));
        }
    }
    if spec.reverse_extensions {
        exts.reverse();
    }
    if spec.grease {
        exts.insert(0, (grease, Vec::new()));
    }

    let mut body = Writer::new();
    body.u16(spec.legacy_version).bytes(&random).vec8(|w| {
        w.bytes(&session_id);
    });
    body.vec16(|w| {
        for c in &ciphers {
            w.u16(*c);
        }
    });
    body.vec8(|w| {
        w.u8(0);
    });
    crate::negotiate::encode_extensions(&mut body, &exts);
    let body = body.finish().unwrap_or_default();
    let msg =
        crate::codec::handshake_message(crate::codes::hs::CLIENT_HELLO, &body).unwrap_or_default();
    let mut rec = Writer::new();
    rec.u8(crate::codes::content::HANDSHAKE)
        .u16(0x0301)
        .vec16(|w| {
            w.bytes(&msg);
        });
    rec.finish().unwrap_or_default()
}

/// One probe's contribution: `cipher|version|alpn|ext-ext-…` from the ServerHello, or `|||`
/// when the server did not answer with one.
pub fn probe_result(server_bytes: &[u8]) -> String {
    let d = describe_server_bytes(server_bytes);
    match d.server_hello {
        Some(sh) => {
            let exts: Vec<String> = sh
                .extension_types()
                .iter()
                .map(|t| format!("{t:04x}"))
                .collect();
            format!(
                "{:04x}|{:04x}|{}|{}",
                sh.cipher_suite.0,
                sh.selected_version.0,
                sh.alpn.unwrap_or_default(),
                exts.join("-")
            )
        }
        None => "|||".to_owned(),
    }
}

/// Joins per-probe results into the JARM-style raw fingerprint.
pub fn jarm_style_raw(results: &[String]) -> String {
    results.join(",")
}
