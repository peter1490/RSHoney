//! The ten JARM probe ClientHellos, as built by salesforce/jarm `jarm.py` v1.0 (BSD-3-Clause).

use serde::{Deserialize, Serialize};

use crate::tls::build::len16;

/// Protocol version a probe advertises.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JarmVersion {
    /// SSL 3.0 (record and hello version 0x0300).
    Ssl3,
    /// TLS 1.0 (0x0301).
    Tls10,
    /// TLS 1.1 (0x0302).
    Tls11,
    /// TLS 1.2 (0x0303).
    Tls12,
    /// TLS 1.3: record version 0x0301, hello version 0x0303, supported_versions always sent.
    Tls13,
}

/// Which cipher list a probe offers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JarmCipherList {
    /// All 69 suites (`ALL`).
    All,
    /// All suites except the TLS 1.3 ones (`NO1.3`).
    No13,
}

/// List reordering (`cipher_mung` in the reference).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JarmOrder {
    /// Unchanged.
    Forward,
    /// Reversed.
    Reverse,
    /// The middle element (odd lengths), then the first half reversed.
    TopHalf,
    /// The second half (without the middle element for odd lengths).
    BottomHalf,
    /// Middle element, then alternately right and left of it.
    MiddleOut,
}

/// ALPN list a probe offers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JarmAlpn {
    /// http/0.9, http/1.0, http/1.1, spdy/1, spdy/2, spdy/3, h2, h2c, hq.
    Standard,
    /// The same without h2 and http/1.1 (`RARE_APLN`).
    Rare,
}

/// supported_versions extension mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JarmSupportedVersions {
    /// TLS 1.0–1.2 (`1.2_SUPPORT`).
    Tls12,
    /// No extension, unless the probe version is TLS 1.3 (`NO_SUPPORT`).
    None,
    /// TLS 1.0–1.3 (`1.3_SUPPORT`).
    Tls13,
}

/// One probe descriptor (one row of the reference `queue`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct JarmProbeSpec {
    /// Reference name, for reports.
    pub name: &'static str,
    /// Advertised version.
    pub version: JarmVersion,
    /// Cipher list.
    pub ciphers: JarmCipherList,
    /// Cipher order.
    pub cipher_order: JarmOrder,
    /// Insert GREASE values (cipher, extension, key share, supported_versions).
    pub grease: bool,
    /// ALPN list.
    pub alpn: JarmAlpn,
    /// supported_versions mode.
    pub supported_versions: JarmSupportedVersions,
    /// Order applied to the ALPN list and supported_versions list ("extension order").
    pub extension_order: JarmOrder,
}

/// The ten standard probes, in the order whose answers form the JARM hash.
pub const STANDARD_PROBES: [JarmProbeSpec; 10] = {
    use JarmAlpn::{Rare, Standard};
    use JarmCipherList::{All, No13};
    use JarmOrder::{BottomHalf, Forward, MiddleOut, Reverse, TopHalf};
    use JarmSupportedVersions as Sv;
    use JarmVersion::{Tls11, Tls12, Tls13};
    // One positional argument per column of the reference's probe table.
    #[allow(clippy::too_many_arguments)]
    const fn p(
        name: &'static str,
        version: JarmVersion,
        ciphers: JarmCipherList,
        cipher_order: JarmOrder,
        grease: bool,
        alpn: JarmAlpn,
        supported_versions: Sv,
        extension_order: JarmOrder,
    ) -> JarmProbeSpec {
        JarmProbeSpec {
            name,
            version,
            ciphers,
            cipher_order,
            grease,
            alpn,
            supported_versions,
            extension_order,
        }
    }
    [
        p(
            "tls1_2_forward",
            Tls12,
            All,
            Forward,
            false,
            Standard,
            Sv::Tls12,
            Reverse,
        ),
        p(
            "tls1_2_reverse",
            Tls12,
            All,
            Reverse,
            false,
            Standard,
            Sv::Tls12,
            Forward,
        ),
        p(
            "tls1_2_top_half",
            Tls12,
            All,
            TopHalf,
            false,
            Standard,
            Sv::None,
            Forward,
        ),
        p(
            "tls1_2_bottom_half",
            Tls12,
            All,
            BottomHalf,
            false,
            Rare,
            Sv::None,
            Forward,
        ),
        p(
            "tls1_2_middle_out",
            Tls12,
            All,
            MiddleOut,
            true,
            Rare,
            Sv::None,
            Reverse,
        ),
        // Named "middle_out" in the reference but sent in forward order.
        p(
            "tls1_1_middle_out",
            Tls11,
            All,
            Forward,
            false,
            Standard,
            Sv::None,
            Forward,
        ),
        p(
            "tls1_3_forward",
            Tls13,
            All,
            Forward,
            false,
            Standard,
            Sv::Tls13,
            Reverse,
        ),
        p(
            "tls1_3_reverse",
            Tls13,
            All,
            Reverse,
            false,
            Standard,
            Sv::Tls13,
            Forward,
        ),
        p(
            "tls1_3_invalid",
            Tls13,
            No13,
            Forward,
            false,
            Standard,
            Sv::Tls13,
            Forward,
        ),
        p(
            "tls1_3_middle_out",
            Tls13,
            All,
            MiddleOut,
            true,
            Standard,
            Sv::Tls13,
            Reverse,
        ),
    ]
};

/// The `ALL` cipher list, in the reference's wire order.
pub const ALL_CIPHERS: [u16; 69] = [
    0x0016, 0x0033, 0x0067, 0xc09e, 0xc0a2, 0x009e, 0x0039, 0x006b, 0xc09f, 0xc0a3, 0x009f, 0x0045,
    0x00be, 0x0088, 0x00c4, 0x009a, 0xc008, 0xc009, 0xc023, 0xc0ac, 0xc0ae, 0xc02b, 0xc00a, 0xc024,
    0xc0ad, 0xc0af, 0xc02c, 0xc072, 0xc073, 0xcca9, 0x1302, 0x1301, 0xcc14, 0xc007, 0xc012, 0xc013,
    0xc027, 0xc02f, 0xc014, 0xc028, 0xc030, 0xc060, 0xc061, 0xc076, 0xc077, 0xcca8, 0x1305, 0x1304,
    0x1303, 0xcc13, 0xc011, 0x000a, 0x002f, 0x003c, 0xc09c, 0xc0a0, 0x009c, 0x0035, 0x003d, 0xc09d,
    0xc0a1, 0x009d, 0x0041, 0x00ba, 0x0084, 0x00c0, 0x0007, 0x0004, 0x0005,
];

/// The sixteen GREASE values, in the reference's order.
pub const GREASE_VALUES: [u16; 16] = [
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
    0xcaca, 0xdada, 0xeaea, 0xfafa,
];

const ALPN_STANDARD: [&[u8]; 9] = [
    b"http/0.9",
    b"http/1.0",
    b"http/1.1",
    b"spdy/1",
    b"spdy/2",
    b"spdy/3",
    b"h2",
    b"h2c",
    b"hq",
];
const ALPN_RARE: [&[u8]; 7] = [
    b"http/0.9",
    b"http/1.0",
    b"spdy/1",
    b"spdy/2",
    b"spdy/3",
    b"h2c",
    b"hq",
];

/// `cipher_mung` from the reference, without panics.
pub fn reorder<T: Clone>(items: &[T], order: JarmOrder) -> Vec<T> {
    let len = items.len();
    let half = len / 2;
    match order {
        JarmOrder::Forward => items.to_vec(),
        JarmOrder::Reverse => items.iter().rev().cloned().collect(),
        JarmOrder::BottomHalf => {
            let start = if len % 2 == 1 {
                half.saturating_add(1)
            } else {
                half
            };
            items.get(start..).unwrap_or(&[]).to_vec()
        }
        JarmOrder::TopHalf => {
            let mut out = Vec::with_capacity(half.saturating_add(1));
            if len % 2 == 1 {
                out.extend(items.get(half).cloned());
            }
            out.extend(reorder(
                &reorder(items, JarmOrder::Reverse),
                JarmOrder::BottomHalf,
            ));
            out
        }
        JarmOrder::MiddleOut => {
            let mut out = Vec::with_capacity(len);
            if len % 2 == 1 {
                out.extend(items.get(half).cloned());
                for i in 1..=half {
                    out.extend(items.get(half.saturating_add(i)).cloned());
                    out.extend(items.get(half.saturating_sub(i)).cloned());
                }
            } else {
                for i in 1..=half {
                    out.extend(items.get((half + i).saturating_sub(1)).cloned());
                    out.extend(items.get(half.saturating_sub(i)).cloned());
                }
            }
            out
        }
    }
}

/// Source of the random bytes a probe needs (client random, session id, key share, GREASE).
pub trait ProbeRandom {
    /// Fills `buf` with random bytes.
    fn fill(&mut self, buf: &mut [u8]);
}

impl ProbeRandom for &dyn rsh_base::Env {
    fn fill(&mut self, buf: &mut [u8]) {
        self.fill_random(buf);
    }
}

fn choose_grease(rng: &mut dyn ProbeRandom) -> [u8; 2] {
    let mut b = [0u8; 1];
    rng.fill(&mut b);
    let idx = usize::from(b[0] & 0x0f);
    GREASE_VALUES
        .get(idx)
        .copied()
        .unwrap_or(0x0a0a)
        .to_be_bytes()
}

fn random_bytes<const N: usize>(rng: &mut dyn ProbeRandom) -> [u8; N] {
    let mut b = [0u8; N];
    rng.fill(&mut b);
    b
}

fn versions(v: JarmVersion) -> (u16, u16) {
    // (record version, hello version)
    match v {
        JarmVersion::Ssl3 => (0x0300, 0x0300),
        JarmVersion::Tls10 => (0x0301, 0x0301),
        JarmVersion::Tls11 => (0x0302, 0x0302),
        JarmVersion::Tls12 => (0x0303, 0x0303),
        JarmVersion::Tls13 => (0x0301, 0x0303),
    }
}

/// The cipher list of a probe, after reordering and GREASE (GREASE drawn from `rng`).
fn probe_ciphers(spec: &JarmProbeSpec, rng: &mut dyn ProbeRandom) -> Vec<u8> {
    let base: Vec<u16> = match spec.ciphers {
        JarmCipherList::All => ALL_CIPHERS.to_vec(),
        JarmCipherList::No13 => ALL_CIPHERS
            .iter()
            .copied()
            .filter(|c| c >> 8 != 0x13)
            .collect(),
    };
    let list = reorder(&base, spec.cipher_order);
    let mut out = Vec::with_capacity(list.len().saturating_add(1).saturating_mul(2));
    if spec.grease {
        out.extend_from_slice(&choose_grease(rng));
    }
    for c in list {
        out.extend_from_slice(&c.to_be_bytes());
    }
    out
}

fn alpn_extension(spec: &JarmProbeSpec) -> Vec<u8> {
    let base: Vec<&[u8]> = match spec.alpn {
        JarmAlpn::Standard => ALPN_STANDARD.to_vec(),
        JarmAlpn::Rare => ALPN_RARE.to_vec(),
    };
    let list = reorder(&base, spec.extension_order);
    let mut all = Vec::new();
    for p in list {
        all.push(u8::try_from(p.len()).unwrap_or(u8::MAX));
        all.extend_from_slice(p);
    }
    let mut ext = vec![0x00, 0x10];
    ext.extend_from_slice(&len16(all.len().saturating_add(2)));
    ext.extend_from_slice(&len16(all.len()));
    ext.extend_from_slice(&all);
    ext
}

fn key_share(grease: bool, rng: &mut dyn ProbeRandom) -> Vec<u8> {
    let mut share = Vec::new();
    if grease {
        share.extend_from_slice(&choose_grease(rng));
        share.extend_from_slice(&[0x00, 0x01, 0x00]);
    }
    share.extend_from_slice(&[0x00, 0x1d, 0x00, 0x20]);
    share.extend_from_slice(&random_bytes::<32>(rng));
    let mut ext = vec![0x00, 0x33];
    ext.extend_from_slice(&len16(share.len().saturating_add(2)));
    ext.extend_from_slice(&len16(share.len()));
    ext.extend_from_slice(&share);
    ext
}

fn supported_versions(spec: &JarmProbeSpec, grease: bool, rng: &mut dyn ProbeRandom) -> Vec<u8> {
    let base: Vec<u16> = if spec.supported_versions == JarmSupportedVersions::Tls12 {
        vec![0x0301, 0x0302, 0x0303]
    } else {
        vec![0x0301, 0x0302, 0x0303, 0x0304]
    };
    let list = reorder(&base, spec.extension_order);
    let mut versions = Vec::new();
    if grease {
        versions.extend_from_slice(&choose_grease(rng));
    }
    for v in list {
        versions.extend_from_slice(&v.to_be_bytes());
    }
    let mut ext = vec![0x00, 0x2b];
    ext.extend_from_slice(&len16(versions.len().saturating_add(1)));
    ext.push(u8::try_from(versions.len()).unwrap_or(u8::MAX));
    ext.extend_from_slice(&versions);
    ext
}

fn server_name(host: &[u8]) -> Vec<u8> {
    let mut ext = vec![0x00, 0x00];
    ext.extend_from_slice(&len16(host.len().saturating_add(5)));
    ext.extend_from_slice(&len16(host.len().saturating_add(3)));
    ext.push(0x00);
    ext.extend_from_slice(&len16(host.len()));
    ext.extend_from_slice(host);
    ext
}

fn extensions(spec: &JarmProbeSpec, host: &[u8], rng: &mut dyn ProbeRandom) -> Vec<u8> {
    let mut all = Vec::new();
    if spec.grease {
        all.extend_from_slice(&choose_grease(rng));
        all.extend_from_slice(&[0x00, 0x00]);
    }
    all.extend_from_slice(&server_name(host));
    // extended_master_secret, max_fragment_length, renegotiation_info.
    all.extend_from_slice(&[0x00, 0x17, 0x00, 0x00]);
    all.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0x01]);
    all.extend_from_slice(&[0xff, 0x01, 0x00, 0x01, 0x00]);
    // supported_groups: x25519, secp256r1, secp384r1, secp521r1.
    all.extend_from_slice(&[
        0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19,
    ]);
    // ec_point_formats: uncompressed. session_ticket: empty.
    all.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    all.extend_from_slice(&[0x00, 0x23, 0x00, 0x00]);
    all.extend_from_slice(&alpn_extension(spec));
    // signature_algorithms.
    all.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x14, 0x00, 0x12, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08,
        0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01, 0x02, 0x01,
    ]);
    all.extend_from_slice(&key_share(spec.grease, rng));
    // psk_key_exchange_modes: psk_dhe_ke.
    all.extend_from_slice(&[0x00, 0x2d, 0x00, 0x02, 0x01, 0x01]);
    if spec.version == JarmVersion::Tls13 || spec.supported_versions == JarmSupportedVersions::Tls12
    {
        all.extend_from_slice(&supported_versions(spec, spec.grease, rng));
    }
    let mut out = len16(all.len()).to_vec();
    out.extend_from_slice(&all);
    out
}

/// Builds one probe: a complete TLS record carrying the ClientHello, byte-for-byte as the
/// reference does, with randomness (and GREASE choices) drawn from `rng` in the reference's
/// order: client random, session id, cipher GREASE, extension GREASE, key-share GREASE, key
/// share, supported_versions GREASE.
pub fn build_probe(spec: &JarmProbeSpec, host: &str, rng: &mut dyn ProbeRandom) -> Vec<u8> {
    let (record_version, hello_version) = versions(spec.version);
    let mut hello = Vec::with_capacity(512);
    hello.extend_from_slice(&hello_version.to_be_bytes());
    hello.extend_from_slice(&random_bytes::<32>(rng));
    let session_id = random_bytes::<32>(rng);
    hello.push(32);
    hello.extend_from_slice(&session_id);
    let ciphers = probe_ciphers(spec, rng);
    hello.extend_from_slice(&len16(ciphers.len()));
    hello.extend_from_slice(&ciphers);
    // One compression method: null.
    hello.extend_from_slice(&[0x01, 0x00]);
    hello.extend_from_slice(&extensions(spec, host.as_bytes(), rng));

    let mut handshake = vec![0x01, 0x00];
    handshake.extend_from_slice(&len16(hello.len()));
    handshake.extend_from_slice(&hello);

    let mut record = vec![0x16];
    record.extend_from_slice(&record_version.to_be_bytes());
    record.extend_from_slice(&len16(handshake.len()));
    record.extend_from_slice(&handshake);
    record
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reorder_matches_reference_semantics() {
        let odd = [1, 2, 3, 4, 5];
        assert_eq!(reorder(&odd, JarmOrder::Reverse), vec![5, 4, 3, 2, 1]);
        assert_eq!(reorder(&odd, JarmOrder::BottomHalf), vec![4, 5]);
        assert_eq!(reorder(&odd, JarmOrder::TopHalf), vec![3, 2, 1]);
        assert_eq!(reorder(&odd, JarmOrder::MiddleOut), vec![3, 4, 2, 5, 1]);
        let even = [1, 2, 3, 4];
        assert_eq!(reorder(&even, JarmOrder::BottomHalf), vec![3, 4]);
        assert_eq!(reorder(&even, JarmOrder::TopHalf), vec![2, 1]);
        assert_eq!(reorder(&even, JarmOrder::MiddleOut), vec![3, 2, 4, 1]);
        let empty: [u8; 0] = [];
        assert!(reorder(&empty, JarmOrder::MiddleOut).is_empty());
        assert!(reorder(&empty, JarmOrder::TopHalf).is_empty());
    }

    #[test]
    fn cipher_lists_have_reference_sizes() {
        assert_eq!(ALL_CIPHERS.len(), 69);
        let no13 = ALL_CIPHERS.iter().filter(|c| *c >> 8 != 0x13).count();
        assert_eq!(no13, 64);
    }
}
