//! The captured transcripts and how a datagram of the engine is compared with one of the
//! reference. Everything here reads the bytes itself: the comparison must not depend on the
//! codec it is testing.

use std::path::PathBuf;

/// One datagram of a capture.
pub struct Step {
    /// Sent by the capturing client (`false`: received from the reference).
    pub send: bool,
    /// Milliseconds since the scenario started.
    pub t_ms: f64,
    /// The destination port of the client's socket (500 or 4500).
    pub port: u16,
    pub bytes: Vec<u8>,
    pub note: String,
    /// The decrypted payload chain `(type, body)`, where the capturing client could open it.
    pub plain: Option<Plain>,
}

#[derive(Clone, Debug)]
pub struct Plain {
    /// `(type, critical byte, body)`.
    pub payloads: Vec<(u8, u8, Vec<u8>)>,
    /// The client's keys could not open it (it had the wrong secret): it was opened with the
    /// responder's.
    pub responder_key: bool,
}

pub struct Scenario {
    pub group: String,
    pub target: String,
    pub id: String,
    pub steps: Vec<Step>,
}

/// The capturing client wrote a decrypted chain as a list, or as an object that names it
/// (`payloads`, or `clear` for what was sent unencrypted) and its exchange.
fn plain_of(v: &serde_json::Value) -> Option<Plain> {
    let list = v
        .as_array()
        .or_else(|| v.get("payloads").or_else(|| v.get("clear"))?.as_array())?;
    Some(Plain {
        responder_key: v.get("decrypted-with").is_some(),
        payloads: list
            .iter()
            .map(|p| {
                let critical = &p["critical"];
                let critical = critical
                    .as_u64()
                    .and_then(|c| u8::try_from(c).ok())
                    .unwrap_or_else(|| u8::from(critical.as_bool() == Some(true)) << 7);
                (
                    u8::try_from(p["type"].as_u64().expect("type")).expect("type"),
                    critical,
                    hex::decode(p["body"].as_str().expect("body")).expect("body hex"),
                )
            })
            .collect(),
    })
}

/// All scenarios of one capture group.
pub fn load(group: &str) -> Vec<Scenario> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/captured-strongswan-6.0.1/transcripts")
        .join(format!("{group}.json"));
    let text = std::fs::read_to_string(&path).expect("transcript");
    let v: serde_json::Value = serde_json::from_str(&text).expect("transcript json");
    let target = v["target"].as_str().expect("target").to_owned();
    v["scenarios"]
        .as_array()
        .expect("scenarios")
        .iter()
        .map(|s| Scenario {
            group: group.to_owned(),
            target: target.clone(),
            id: s["id"].as_str().expect("id").to_owned(),
            steps: s["steps"]
                .as_array()
                .expect("steps")
                .iter()
                .map(|e| Step {
                    send: e["dir"] == "send",
                    t_ms: e["t_ms"].as_f64().expect("t_ms"),
                    port: u16::try_from(e["port"].as_u64().expect("port")).expect("port"),
                    bytes: hex::decode(e["hex"].as_str().expect("hex")).expect("hex"),
                    note: e["note"].as_str().unwrap_or_default().to_owned(),
                    plain: e.get("plain").and_then(plain_of),
                })
                .collect(),
        })
        .collect()
}

pub fn scenario(group: &str, id: &str) -> Scenario {
    load(group)
        .into_iter()
        .find(|s| s.id == id)
        .unwrap_or_else(|| panic!("no scenario {group}/{id}"))
}

/// The fixed IKE header of a datagram.
#[derive(Clone, Copy, Debug)]
pub struct Head {
    pub i_spi: [u8; 8],
    pub r_spi: [u8; 8],
    pub next: u8,
    pub version: u8,
    pub exchange: u8,
    pub flags: u8,
    pub message_id: u32,
    pub length: u32,
}

pub fn head(d: &[u8]) -> Option<Head> {
    let h: &[u8; 28] = d.first_chunk()?;
    Some(Head {
        i_spi: h[0..8].try_into().ok()?,
        r_spi: h[8..16].try_into().ok()?,
        next: h[16],
        version: h[17],
        exchange: h[18],
        flags: h[19],
        message_id: u32::from_be_bytes(h[20..24].try_into().ok()?),
        length: u32::from_be_bytes(h[24..28].try_into().ok()?),
    })
}

/// `(type, reserved or critical byte, body)` of every payload of a clear chain.
pub fn payloads(mut next: u8, mut rest: &[u8]) -> Vec<(u8, u8, Vec<u8>)> {
    let mut out = Vec::new();
    while next != 0 && rest.len() >= 4 {
        let len = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        if len < 4 || len > rest.len() {
            break;
        }
        out.push((next, rest[1], rest[4..len].to_vec()));
        next = rest[0];
        rest = &rest[len..];
    }
    out
}

/// Whether the payloads of this datagram are encrypted.
pub fn encrypted(d: &[u8]) -> bool {
    head(d).is_some_and(|h| {
        if h.version >> 4 == 1 {
            h.flags & 1 != 0
        } else {
            h.next == 46 || h.next == 53
        }
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum SpiKind {
    Zero,
    /// The value the request carried.
    Echo,
    /// Chosen by the responder.
    Chosen,
}

#[derive(Debug, PartialEq, Eq)]
pub enum BodyShape {
    Exact(Vec<u8>),
    /// The leading bytes that do not vary between runs, and the whole length.
    Masked {
        fixed: Vec<u8>,
        len: usize,
    },
    /// An IKEv1 notification about the SA named in the header.
    AboutThisSa {
        fixed: Vec<u8>,
        spi_is_header_cookies: bool,
        data: Vec<u8>,
    },
}

/// Everything about a reply that does not vary between two runs of one system.
#[derive(Debug, PartialEq, Eq)]
pub struct Shape {
    pub initiator_spi_echoed: bool,
    pub responder_spi: SpiKind,
    pub next: u8,
    pub version: u8,
    pub exchange: u8,
    pub flags: u8,
    /// `None` for an IKEv1 informational, whose message ID is random.
    pub message_id: Option<u32>,
    pub length: u32,
    pub datagram_len: usize,
    pub payloads: Vec<(u8, u8, BodyShape)>,
}

fn body_shape(v1: bool, ptype: u8, body: &[u8], h: &Head) -> BodyShape {
    let masked = |keep: usize| BodyShape::Masked {
        fixed: body.get(..keep).unwrap_or(body).to_vec(),
        len: body.len(),
    };
    match (v1, ptype) {
        // Key exchange and nonce values, hashes over them, NAT detection.
        (false, 34) => masked(4),
        (false, 40) | (true, 4 | 8 | 10 | 20 | 130) => masked(0),
        // NAT detection and cookie notifications: protocol, SPI size and type only.
        (false, 41) if matches!(body.get(2..4), Some([0x40, 0x04..=0x06])) => masked(4),
        (true, 11) if body.get(5) == Some(&16) && body.len() >= 24 => BodyShape::AboutThisSa {
            fixed: body[..8].to_vec(),
            spi_is_header_cookies: body[8..16] == h.i_spi && body[16..24] == h.r_spi,
            data: body[24..].to_vec(),
        },
        _ => BodyShape::Exact(body.to_vec()),
    }
}

/// The shape of `reply`, the answer to `request`.
pub fn shape(reply: &[u8], request: &[u8]) -> Shape {
    let h = head(reply).expect("a reply has a header");
    let q = head(request);
    let v1 = h.version >> 4 == 1;
    let responder_spi = if h.r_spi == [0; 8] {
        SpiKind::Zero
    } else if q.is_some_and(|q| q.r_spi == h.r_spi) {
        SpiKind::Echo
    } else {
        SpiKind::Chosen
    };
    Shape {
        initiator_spi_echoed: q.is_some_and(|q| q.i_spi == h.i_spi),
        responder_spi,
        next: h.next,
        version: h.version,
        exchange: h.exchange,
        flags: h.flags,
        message_id: (!(v1 && h.exchange == 5)).then_some(h.message_id),
        length: h.length,
        datagram_len: reply.len(),
        payloads: if encrypted(reply) {
            Vec::new()
        } else {
            payloads(h.next, &reply[28..])
                .into_iter()
                .map(|(t, c, b)| (t, c, body_shape(v1, t, &b, &h)))
                .collect()
        },
    }
}
