//! Decompressors against the examples of MS-XCA 3, streams made by Samba 4.22.11's own
//! compressors (`tests/fixtures/samba-4.22.11-xca`), an independent LZNT1 compressor, and
//! hostile input.

use proptest::prelude::*;

use super::*;

const SPEC_LZ77_ALPHABET: &str = "\
    3f0000006162636465666768696a6b6c6d6e6f707172737475767778797a";
const SPEC_LZ77_ABC: &str = "\
    ffffff1f61626317000fff2601";
const SPEC_HUFFMAN_ALPHABET: &str = "\
    00000000000000000000000000000000000000000000000000000000000000000000000000000000\
    00000000000000005055555555555555555555454404000000000000000000000000000000000000\
    00000000000000000000000000000000000000000000000000000000000000000000000000000000\
    00000000000000000400000000000000000000000000000000000000000000000000000000000000\
    00000000000000000000000000000000000000000000000000000000000000000000000000000000\
    00000000000000000000000000000000000000000000000000000000000000000000000000000000\
    00000000000000000000000000000000d8523ed794115be9195ff9d67cdf8d0400000000";
const SPEC_HUFFMAN_ABC: &str = "\
    00000000000000000000000000000000000000000000000000000000000000000000000000000000\
    00000000000000003023000000000000000000000000000000000000000000000000000000000000\
    00000000000000000000000000000000000000000000000000000000000000000000000000000000\
    00000000000000000200000000000000000000000000002000000000000000000000000000000000\
    00000000000000000000000000000000000000000000000000000000000000000000000000000000\
    00000000000000000000000000000000000000000000000000000000000000000000000000000000\
    00000000000000000000000000000000a8dc0000ff2601";
const SPEC_LZNT1: &str = "\
    38b08846232000204720410010a24701a045204400084501507900c045200524138805b4024a44ef\
    0358028c091601484500be009e000401189000";
const SPEC_LZNT1_TEXT: &str = "\
    F# F# G A A G F# E D D E F# F# E E F# F# G A A G F# E D D E F# E D D E E F# D E F# G F# D E F# G F# E D E A F# F# G A A G F# E D D E F# E D D\0";

fn hex(s: &str) -> Vec<u8> {
    let digit = |c: u8| (c as char).to_digit(16).unwrap() as u8;
    s.as_bytes()
        .chunks(2)
        .map(|c| digit(c[0]) << 4 | digit(c[1]))
        .collect()
}

type Decompressor = fn(&[u8], &mut Vec<u8>, usize) -> Result<()>;

fn run(f: Decompressor, input: &[u8], size: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    f(input, &mut out, size)?;
    Ok(out)
}

#[test]
fn specification_examples() {
    let alphabet = b"abcdefghijklmnopqrstuvwxyz".to_vec();
    let abc = b"abc".repeat(100);
    for (f, z, plain) in [
        (lz77 as Decompressor, SPEC_LZ77_ALPHABET, &alphabet),
        (lz77, SPEC_LZ77_ABC, &abc),
        (lz77_huffman, SPEC_HUFFMAN_ALPHABET, &alphabet),
        (lz77_huffman, SPEC_HUFFMAN_ABC, &abc),
    ] {
        assert_eq!(&run(f, &hex(z), plain.len()).unwrap(), plain);
        // One byte more or less than the stream holds is refused.
        assert!(run(f, &hex(z), plain.len() + 1).is_err());
    }
    // A stream holding more than the declared size is refused, except that a Huffman stream is
    // read only until the size is reached: its trailing symbols are not looked at.
    assert!(run(lz77, &hex(SPEC_LZ77_ALPHABET), alphabet.len() - 1).is_err());
    assert!(run(lz77, &hex(SPEC_LZ77_ABC), abc.len() - 1).is_err());
    assert!(run(lz77_huffman, &hex(SPEC_HUFFMAN_ABC), abc.len() - 1).is_err());
    assert_eq!(
        run(
            lz77_huffman,
            &hex(SPEC_HUFFMAN_ALPHABET),
            alphabet.len() - 1
        )
        .unwrap(),
        alphabet[..alphabet.len() - 1]
    );
    let text = SPEC_LZNT1_TEXT.as_bytes();
    assert_eq!(run(lznt1, &hex(SPEC_LZNT1), text.len()).unwrap(), text);
    assert!(run(lznt1, &hex(SPEC_LZNT1), text.len() + 1).is_err());
    assert!(run(lznt1, &hex(SPEC_LZNT1), text.len() - 1).is_err());
}

// The input generators of `tests/fixtures/samba-4.22.11-xca/generate.py`.

fn lcg(n: usize, seed: u32) -> Vec<u8> {
    let mut x = seed;
    (0..n)
        .map(|_| {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (x >> 16) as u8
        })
        .collect()
}

fn text(n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while out.len() < n {
        out.extend_from_slice(
            format!("line {i} of an illustrative document, the same words again and again.\n")
                .as_bytes(),
        );
        i += 1;
    }
    out.truncate(n);
    out
}

fn mix(n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0u32;
    while out.len() < n {
        out.extend(lcg(700, i + 1));
        out.extend(std::iter::repeat_n((i & 0xFF) as u8, 900));
        out.extend(lcg(700, i + 1));
        i += 1;
    }
    out.truncate(n);
    out
}

macro_rules! vector {
    ($name:literal) => {
        (
            $name,
            &include_bytes!(concat!(
                "../../../tests/fixtures/samba-4.22.11-xca/",
                $name,
                ".lz77"
            ))[..],
            &include_bytes!(concat!(
                "../../../tests/fixtures/samba-4.22.11-xca/",
                $name,
                ".huffman"
            ))[..],
        )
    };
}

fn samba_vectors() -> Vec<(&'static [u8], &'static [u8], Vec<u8>)> {
    [
        (vector!("one"), b"a".to_vec()),
        (vector!("short"), b"abcdefghijklmnopqrstuvwxyz".to_vec()),
        (
            vector!("thirty-two"),
            b"abcdefghijklmnopqrstuvwxyz012345".to_vec(),
        ),
        (vector!("text"), text(5000)),
        (vector!("text-blocks"), text(150_000)),
        (vector!("long-run"), b"a".repeat(200_000)),
        (vector!("mix"), mix(20_000)),
        (vector!("noise"), lcg(3000, 7)),
    ]
    .into_iter()
    .map(|((_, plain_z, huffman_z), plain)| (plain_z, huffman_z, plain))
    .collect()
}

#[test]
fn streams_of_samba_compressors() {
    for (plain_z, huffman_z, plain) in samba_vectors() {
        assert!(
            run(lz77, plain_z, plain.len()).unwrap() == plain,
            "lz77, {} bytes",
            plain.len()
        );
        assert!(
            run(lz77_huffman, huffman_z, plain.len()).unwrap() == plain,
            "huffman, {} bytes",
            plain.len()
        );
    }
}

/// Every prefix and single-byte change of the small Samba streams: an error or a result of the
/// declared size, never a panic or more output.
#[test]
fn damaged_streams() {
    for (plain_z, huffman_z, plain) in samba_vectors().into_iter().filter(|v| v.2.len() <= 5000) {
        for (f, z) in [
            (lz77 as Decompressor, plain_z),
            (lz77_huffman as Decompressor, huffman_z),
        ] {
            for cut in 0..z.len() {
                let mut out = Vec::new();
                let r = f(&z[..cut], &mut out, plain.len());
                assert!(out.len() <= plain.len());
                assert!(r.is_err() || out.len() == plain.len());
            }
            for at in 0..z.len() {
                let mut bad = z.to_vec();
                bad[at] ^= 0x5A;
                let mut out = Vec::new();
                let r = f(&bad, &mut out, plain.len());
                assert!(out.len() <= plain.len());
                assert!(r.is_err() || out.len() == plain.len());
            }
        }
    }
}

fn unchained(a: u16, prefix: &[u8], original: u32, data: &[u8]) -> Vec<u8> {
    let mut m = vec![0xFC, b'S', b'M', b'B'];
    m.extend(original.to_le_bytes());
    m.extend(a.to_le_bytes());
    m.extend(0u16.to_le_bytes());
    m.extend((prefix.len() as u32).to_le_bytes());
    m.extend_from_slice(prefix);
    m.extend_from_slice(data);
    m
}

fn chained(original: u32, payloads: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut m = vec![0xFC, b'S', b'M', b'B'];
    m.extend(original.to_le_bytes());
    for (i, (a, data)) in payloads.iter().enumerate() {
        m.extend(a.to_le_bytes());
        m.extend(u16::from(i == 0).to_le_bytes());
        m.extend((data.len() as u32).to_le_bytes());
        m.extend_from_slice(data);
    }
    m
}

fn pattern(byte: u8, repetitions: u32) -> Vec<u8> {
    let mut d = vec![byte, 0, 0, 0];
    d.extend(repetitions.to_le_bytes());
    d
}

fn sized(original: u32, z: &[u8]) -> Vec<u8> {
    let mut d = original.to_le_bytes().to_vec();
    d.extend_from_slice(z);
    d
}

const ALL: [u16; 5] = [
    algorithm::LZNT1,
    algorithm::LZ77,
    algorithm::LZ77_HUFFMAN,
    algorithm::PATTERN_V1,
    algorithm::LZ4,
];

/// What a stream may not do, whatever its declared size says.
#[test]
fn streams_stay_inside_their_bounds() {
    // One literal, then a match from two bytes back: before the stream, or before the payload
    // in a chain, although the message has a byte there.
    let z = [&0x4000_0000u32.to_le_bytes()[..], b"a", &[1 << 3, 0]].concat();
    assert!(run(lz77, &z, 4).is_err());
    let mut out = b"before".to_vec();
    assert!(lz77(&z, &mut out, 4).is_err());

    // An LZNT1 chunk holds 4096 bytes: a literal and a match of 4095, not of 4098.
    let chunk = |token: u16| [&[0x03, 0xB0, 0x02, b'a'][..], &token.to_le_bytes()].concat();
    assert_eq!(run(lznt1, &chunk(0x0FFC), 4096), Ok(vec![b'a'; 4096]));
    assert!(run(lznt1, &chunk(0x0FFF), 4099).is_err());

    // A Huffman code of one symbol leaves half of the codes without a meaning.
    let mut z = vec![0; 256 + 8];
    z[usize::from(b'a') / 2] = 0x10;
    assert!(run(lz77_huffman, &z, 1).is_err());
}

/// Blocks written by hand from the LZ4 block format: literals only; literals, then a match
/// that overlaps what it writes, then the closing literals.
#[test]
fn lz4_blocks() {
    let plain = [&[0x50][..], b"hello"].concat();
    assert_eq!(run(lz4, &plain, 5), Ok(b"hello".to_vec()));

    // Three literals, a match of 12 bytes three back, five closing literals.
    let z = [&[0x38][..], b"abc", &[3, 0], &[0x50], b"vwxyz"].concat();
    let whole = [&b"abc".repeat(5)[..], b"vwxyz"].concat();
    assert_eq!(run(lz4, &z, 20), Ok(whole.clone()));
    // The declared size is the size, neither more nor less.
    assert!(run(lz4, &z, 19).is_err());
    assert!(run(lz4, &z, 21).is_err());
    // A match from before the block, and a truncated one.
    assert!(run(lz4, &[0x10, b'a', 9, 0, 0], 20).is_err());
    assert!(run(lz4, &z[..5], 20).is_err());

    // In both forms of the transform header; matches do not reach into the prefix.
    let m = unchained(algorithm::LZ4, b"head", 20, &z);
    let got = decompress(&m, &ALL, false, 4096).unwrap();
    assert_eq!(got, [&b"head"[..], &whole].concat());
    let m = chained(20, &[(algorithm::LZ4, sized(20, &z))]);
    assert_eq!(decompress(&m, &ALL, true, 4096), Ok(whole));
    assert_eq!(
        decompress(&m, &[algorithm::LZNT1], true, 4096),
        Err(CompressError::Algorithm)
    );
}

#[test]
fn transform_headers() {
    let abc = b"abc".repeat(100);
    let z = hex(SPEC_LZ77_ABC);

    // Unchained, with an uncompressed prefix.
    let m = unchained(algorithm::LZ77, b"head", 300, &z);
    let got = decompress(&m, &ALL, false, 4096).unwrap();
    assert_eq!(got, [&b"head"[..], &abc].concat());
    assert_eq!(
        decompress(&m, &ALL, false, 303),
        Err(CompressError::TooLarge)
    );
    assert_eq!(
        decompress(&m, &[algorithm::LZNT1], false, 4096),
        Err(CompressError::Algorithm)
    );
    let lying = unchained(algorithm::LZ77, b"", 299, &z);
    assert_eq!(
        decompress(&lying, &ALL, false, 4096),
        Err(CompressError::Size)
    );
    let past = [&m[..12], &1000u32.to_le_bytes()[..], &m[16..]].concat();
    assert_eq!(
        decompress(&past, &ALL, false, 4096),
        Err(CompressError::Truncated)
    );
    // Pattern_V1 exists only inside a chain; NONE is not an algorithm of a message, and 6 is
    // none the protocol names.
    for a in [algorithm::NONE, algorithm::PATTERN_V1, 6] {
        let m = unchained(a, b"", 300, &z);
        assert_eq!(
            decompress(&m, &[0, 4, 6], false, 4096),
            Err(CompressError::Algorithm)
        );
    }

    // Chained: verbatim, pattern and compressed payloads.
    let m = chained(
        4 + 70 + 300,
        &[
            (algorithm::NONE, b"head".to_vec()),
            (algorithm::PATTERN_V1, pattern(b'z', 70)),
            (algorithm::LZ77, sized(300, &z)),
        ],
    );
    let got = decompress(&m, &ALL, true, 4096).unwrap();
    assert_eq!(got, [&b"head"[..], &[b'z'; 70], &abc].concat());
    assert_eq!(
        decompress(&m, &ALL, false, 4096),
        Err(CompressError::Algorithm)
    );
    assert_eq!(
        decompress(&m, &[algorithm::LZ77], true, 4096),
        Err(CompressError::Algorithm)
    );
    assert_eq!(
        decompress(&m, &ALL, true, 373),
        Err(CompressError::TooLarge)
    );
    assert_eq!(
        decompress(&m[..m.len() - 1], &ALL, true, 4096),
        Err(CompressError::Truncated)
    );
    for bad in [
        chained(10, &[(algorithm::PATTERN_V1, pattern(0, u32::MAX))]),
        chained(10, &[(algorithm::NONE, vec![0; 11])]),
        chained(10, &[(algorithm::LZ77, sized(u32::MAX, &z))]),
        chained(10, &[(algorithm::NONE, b"short".to_vec())]),
    ] {
        assert_eq!(decompress(&bad, &ALL, true, 4096), Err(CompressError::Size));
    }
}

/// Bytes with runs and repeats, so that the compressor emits matches.
fn compressible() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(
        (proptest::collection::vec(any::<u8>(), 1..40), 1usize..60),
        0..30,
    )
    .prop_map(|parts| {
        parts
            .into_iter()
            .flat_map(|(chunk, times)| chunk.repeat(times))
            .collect()
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn lznt1_reads_an_independent_compressor(plain in compressible()) {
        let mut z = Vec::new();
        ::lznt1::compress(&plain, &mut z);
        prop_assert_eq!(run(lznt1, &z, plain.len()), Ok(plain));
    }

    #[test]
    fn arbitrary_streams_are_bounded(
        input in proptest::collection::vec(any::<u8>(), 0..600),
        size in 0usize..100_000,
    ) {
        for f in [lz77 as Decompressor, lz77_huffman, lznt1, lz4] {
            let mut out = Vec::new();
            let r = f(&input, &mut out, size);
            prop_assert!(out.len() <= size);
            prop_assert!(r.is_err() || out.len() == size);
        }
    }

    #[test]
    fn arbitrary_streams_behind_a_valid_huffman_table(
        lengths in proptest::collection::vec(0u8..16, 0..512),
        tail in proptest::collection::vec(any::<u8>(), 0..300),
        size in 0usize..100_000,
    ) {
        // A complete code (all symbols nine bits long), then a few lengths overwritten.
        let mut input = vec![0x99u8; 256];
        for (slot, l) in input.iter_mut().zip(lengths.iter().take(3)) {
            *slot = *slot & 0xF0 | l;
        }
        input.extend(tail);
        let mut out = Vec::new();
        let r = lz77_huffman(&input, &mut out, size);
        prop_assert!(out.len() <= size);
        prop_assert!(r.is_err() || out.len() == size);
    }

    #[test]
    fn arbitrary_messages_are_bounded(
        head in (any::<u32>(), 0u16..7, 0u16..2, 0u32..64),
        body in proptest::collection::vec(any::<u8>(), 0..300),
        chaining in any::<bool>(),
    ) {
        let (original, a, flags, third) = head;
        let mut m = vec![0xFC, b'S', b'M', b'B'];
        m.extend((original % 200_000).to_le_bytes());
        m.extend(a.to_le_bytes());
        m.extend(flags.to_le_bytes());
        m.extend(third.to_le_bytes());
        m.extend(&body);
        if let Ok(out) = decompress(&m, &ALL, chaining, 65_536) {
            prop_assert!(out.len() <= 65_536);
        }
        let _ = decompress(&body, &ALL, chaining, 65_536);
    }
}
