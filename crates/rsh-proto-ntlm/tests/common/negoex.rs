//! NegoEx messages built from [MS-NEGOEX] §2.2, for the tests. `docker_ref.rs` has Samba's
//! decoder read the same bytes.

pub const CONVERSATION: &str = "00112233-4455-6677-8899-aabbccddeeff";
pub const SCHEME: &str = "5c33530d-eaf9-0d4d-b2ec-4ae3786ec308";
pub const OTHER_SCHEME: &str = "00000000-1111-2222-3333-444444444444";

/// The bytes of a GUID given in its text form.
pub fn guid(text: &str) -> [u8; 16] {
    let hex: Vec<u8> = text.bytes().filter(|b| *b != b'-').collect();
    let mut b = [0u8; 16];
    for (i, pair) in hex.chunks(2).enumerate() {
        b[i] = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    }
    b[..4].reverse();
    b[4..6].reverse();
    b[6..8].reverse();
    b
}

fn u32le(v: usize) -> [u8; 4] {
    u32::try_from(v).unwrap().to_le_bytes()
}

/// A message: the 40-byte header, the rest of the fixed part, and the payload.
fn message(kind: u32, sequence: u32, fixed: &[u8], payload: &[u8]) -> Vec<u8> {
    let header_len = 40 + fixed.len();
    let mut m = b"NEGOEXTS".to_vec();
    m.extend_from_slice(&kind.to_le_bytes());
    m.extend_from_slice(&sequence.to_le_bytes());
    m.extend(u32le(header_len));
    m.extend(u32le(header_len + payload.len()));
    m.extend(guid(CONVERSATION));
    m.extend_from_slice(fixed);
    m.extend_from_slice(payload);
    m
}

/// `INITIATOR_NEGO` offering two schemes and one extension of type 7.
pub fn nego(sequence: u32) -> Vec<u8> {
    let header_len = 96;
    let mut fixed: Vec<u8> = (0..32).collect();
    fixed.extend_from_slice(&0u64.to_le_bytes());
    fixed.extend(u32le(header_len));
    fixed.extend([2, 0, 0, 0]);
    fixed.extend(u32le(header_len + 32));
    fixed.extend([1, 0, 0, 0]);
    let mut payload = guid(SCHEME).to_vec();
    payload.extend(guid(OTHER_SCHEME));
    payload.extend(7u32.to_le_bytes());
    payload.extend(u32le(header_len + 32 + 12));
    payload.extend(u32le(3));
    payload.extend_from_slice(b"xyz");
    message(0, sequence, &fixed, &payload)
}

/// `INITIATOR_META_DATA` carrying five bytes.
pub fn meta_data(sequence: u32) -> Vec<u8> {
    let data = [0x30, 3, 2, 1, 5];
    let mut fixed = guid(SCHEME).to_vec();
    fixed.extend(u32le(64));
    fixed.extend(u32le(data.len()));
    message(2, sequence, &fixed, &data)
}

/// `VERIFY` with a 12-byte RFC 3961 checksum of type 16.
pub fn verify(sequence: u32) -> Vec<u8> {
    let checksum: Vec<u8> = (0..12).collect();
    let mut fixed = guid(SCHEME).to_vec();
    for v in [20, 1, 16, 80, checksum.len()] {
        fixed.extend(u32le(v));
    }
    fixed.extend([0; 4]);
    message(6, sequence, &fixed, &checksum)
}

/// `ALERT` with status 0xc000006d and one alert of type 1.
pub fn alert(sequence: u32) -> Vec<u8> {
    let mut fixed = guid(SCHEME).to_vec();
    fixed.extend(0xc000_006du32.to_le_bytes());
    fixed.extend(u32le(72));
    fixed.extend([1, 0, 0, 0]);
    fixed.extend([0; 4]);
    let mut payload = 1u32.to_le_bytes().to_vec();
    payload.extend(u32le(84));
    payload.extend(u32le(4));
    payload.extend_from_slice(b"abcd");
    message(7, sequence, &fixed, &payload)
}

/// What a client opens with: its offer and the meta data of its first scheme.
pub fn opening() -> Vec<u8> {
    let mut t = nego(0);
    t.extend(meta_data(1));
    t
}
