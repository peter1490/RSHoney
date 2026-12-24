//! The client's side of a TLS 1.3 first flight, for tools that observe a server: a key share
//! that can be completed, and what the server then says under encryption.
//!
//! Nothing here authenticates the server: the certificate and its signature are not checked.
//! The server's bytes are hostile input and every length is checked.

use rsh_base::Env;

use crate::codes::{content, ext, hs};
use crate::crypto::{derive_secret, hkdf_extract};
use crate::kx::{self, Ephemeral};
use crate::record::DirState;
use crate::suites;

/// Most bytes of handshake messages kept from a flight.
const MAX_FLIGHT: usize = 1 << 18;
const MLKEM768_CT_LEN: usize = 1088;

enum Secret {
    Curve(Ephemeral),
    Hybrid(Box<ml_kem::DecapsulationKey768>, Ephemeral),
}

/// A client's key share for a TLS 1.3 group, with what it takes to finish the exchange.
pub struct ClientShare {
    group: u16,
    secret: Secret,
    public: Vec<u8>,
}

impl std::fmt::Debug for ClientShare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientShare")
            .field("group", &self.group)
            .finish_non_exhaustive()
    }
}

impl ClientShare {
    /// A fresh share for X25519, X448, P-256, P-384, P-521 or X25519MLKEM768; `None` for any
    /// other group.
    pub fn generate(group: u16, env: &dyn Env) -> Option<Self> {
        if group == kx::GROUP_X25519_MLKEM768 {
            use ml_kem::KeyExport;
            let mut seed = [0u8; 64];
            env.fill_random(&mut seed);
            let key = ml_kem::DecapsulationKey768::from_seed(seed.into());
            let classical = Ephemeral::generate(kx::GROUP_X25519, env)?;
            let mut public = key.encapsulation_key().to_bytes().as_slice().to_vec();
            public.extend_from_slice(&classical.public);
            return Some(Self {
                group,
                secret: Secret::Hybrid(Box::new(key), classical),
                public,
            });
        }
        let key = Ephemeral::generate(group, env)?;
        Some(Self {
            group,
            public: key.public.clone(),
            secret: Secret::Curve(key),
        })
    }

    /// The group's code point.
    pub fn group(&self) -> u16 {
        self.group
    }

    /// The `key_exchange` bytes to put in the ClientHello.
    pub fn public(&self) -> &[u8] {
        &self.public
    }

    /// The shared secret with the server's share.
    fn agree(&self, server: &[u8]) -> Option<Vec<u8>> {
        match &self.secret {
            Secret::Curve(key) => key.agree(server).ok(),
            Secret::Hybrid(key, classical) => {
                use ml_kem::Decapsulate;
                let (ct, point) = server.split_at_checked(MLKEM768_CT_LEN)?;
                let ct = ml_kem::array::Array::try_from(ct).ok()?;
                let mut shared = key.decapsulate(&ct).as_slice().to_vec();
                shared.extend_from_slice(&classical.agree(point).ok()?);
                Some(shared)
            }
        }
    }
}

/// What the first flight of a TLS 1.3 server holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirstFlight {
    /// The group of the ServerHello's key share.
    pub group: u16,
    /// Type and body of each extension of EncryptedExtensions.
    pub encrypted_extensions: Vec<(u16, Vec<u8>)>,
    /// The server asked for a client certificate.
    pub certificate_requested: bool,
    /// Plaintext length of each protected record of the flight, up to the one that ends it.
    pub record_sizes: Vec<usize>,
}

fn be16(b: &[u8]) -> Option<(usize, &[u8])> {
    let (head, rest) = b.split_first_chunk::<2>()?;
    Some((usize::from(u16::from_be_bytes(*head)), rest))
}

fn extension_list(mut block: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut out = Vec::new();
    while out.len() < 64 {
        let Some((kind, rest)) = be16(block) else {
            break;
        };
        let Some((len, rest)) = be16(rest) else {
            break;
        };
        let Some((body, rest)) = rest.split_at_checked(len) else {
            break;
        };
        out.push((u16::try_from(kind).unwrap_or(0), body.to_vec()));
        block = rest;
    }
    out
}

/// The handshake message at the front of `buf`, header included, and what follows.
fn message(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    let head = buf.first_chunk::<4>()?;
    let len = u32::from_be_bytes([0, head[1], head[2], head[3]]);
    buf.split_at_checked(4usize.checked_add(usize::try_from(len).ok()?)?)
}

/// The suite, key share group and key share of a ServerHello that is no retry request.
fn server_hello(message: &[u8]) -> Option<(u16, u16, &[u8])> {
    let body = message.get(4..)?;
    if message.first() != Some(&hs::SERVER_HELLO) || body.get(2..34)? == crate::tls13::HRR_RANDOM {
        return None;
    }
    let session = usize::from(*body.get(34)?);
    let rest = body.get(35usize.checked_add(session)?..)?;
    let (suite, rest) = be16(rest)?;
    let (_, mut block) = be16(rest.get(1..)?)?;
    loop {
        let (kind, rest) = be16(block)?;
        let (len, rest) = be16(rest)?;
        let (body, rest) = rest.split_at_checked(len)?;
        if kind == usize::from(ext::KEY_SHARE) {
            let (group, key) = be16(body)?;
            let (len, key) = be16(key)?;
            return Some((
                u16::try_from(suite).ok()?,
                u16::try_from(group).ok()?,
                key.get(..len)?,
            ));
        }
        block = rest;
    }
}

/// Reads the server's answer to `client_hello` (the handshake message as sent, offering
/// `share`): `None` when it is no TLS 1.3 flight for that share.
pub fn read_first_flight(
    client_hello: &[u8],
    share: &ClientShare,
    answer: &[u8],
) -> Option<FirstFlight> {
    let mut rest = answer;
    let mut plain = Vec::new();
    let mut protection: Option<DirState> = None;
    let mut handshake = Vec::new();
    let mut out = FirstFlight::default();
    while let Some((head, tail)) = rest.split_first_chunk::<5>() {
        let len = usize::from(u16::from_be_bytes([head[3], head[4]]));
        let (body, tail) = tail.split_at_checked(len)?;
        rest = tail;
        match (head[0], protection.as_mut()) {
            (content::HANDSHAKE, None) => {
                plain.extend_from_slice(body);
                let Some((first, _)) = message(&plain) else {
                    continue;
                };
                let (suite, group, key) = server_hello(first)?;
                if group != share.group {
                    return None;
                }
                let info = suites::lookup(suite)?;
                let shared = share.agree(key)?;
                out.group = group;
                let hash = info.prf;
                let zeros = vec![0u8; hash.output_len()];
                let early = hkdf_extract(hash, &[], &zeros);
                let derived = derive_secret(hash, &early, b"derived", &hash.hash(&[]));
                let secret = hkdf_extract(hash, &derived, &shared);
                let transcript = [client_hello, first].concat();
                let traffic =
                    derive_secret(hash, &secret, b"s hs traffic", &hash.hash(&transcript));
                protection = Some(crate::tls13::traffic_state(hash, info.bulk, &traffic)?);
            }
            (content::APPLICATION_DATA, Some(state)) => {
                let version = u16::from_be_bytes([head[1], head[2]]);
                let (inner, text) = state.open_record(head[0], version, body).ok()?;
                if inner != content::HANDSHAKE {
                    break;
                }
                out.record_sizes.push(text.len());
                handshake.extend_from_slice(&text);
                if handshake.len() > MAX_FLIGHT {
                    return None;
                }
                let mut left = handshake.as_slice();
                let mut finished = false;
                while let Some((one, tail)) = message(left) {
                    let body = one.get(4..)?;
                    match one.first() {
                        Some(&hs::ENCRYPTED_EXTENSIONS) => {
                            let (len, block) = be16(body)?;
                            out.encrypted_extensions = extension_list(block.get(..len)?);
                        }
                        Some(&hs::CERTIFICATE_REQUEST) => out.certificate_requested = true,
                        Some(&hs::FINISHED) => finished = true,
                        _ => {}
                    }
                    left = tail;
                }
                if finished {
                    return Some(out);
                }
            }
            _ => {}
        }
    }
    None
}
