//! Challenge–response HTTP authentication (FORMAT.md §7.5): multi-leg token exchanges
//! (NTLM, Negotiate) kept per connection, and HTTP Digest with stateless nonces (their nonce
//! counts optionally tracked in a bounded table).
//!
//! Every byte read here comes from the network: parsers are bounded and never panic.

use std::collections::HashMap;

use base64::Engine as _;
use hmac::{KeyInit, Mac};
use md5::Md5;
use parking_lot::Mutex;
use rsh_base::{ConnInfo, Mechanism, TokenExchange, TokenExchangeFactory, TokenStep};
use sha2::{Digest as _, Sha256};

use crate::spec::{
    DigestAuthAlgorithmSpec, DigestEncodingSpec, DigestNonceSpec, DigestQopSpec, NonceCountModeSpec,
};

// ---------------------------------------------------------------------------------------------
// Header values
// ---------------------------------------------------------------------------------------------

/// Splits `<scheme> <rest>` and returns `rest` (leading whitespace trimmed) when the scheme
/// equals `scheme` (lower-case) without case.
pub(crate) fn strip_scheme<'v>(value: &'v [u8], scheme: &[u8]) -> Option<&'v [u8]> {
    let v = value.trim_ascii_start();
    let end = v
        .iter()
        .position(|b| b.is_ascii_whitespace())
        .unwrap_or(v.len());
    let (head, rest) = v.split_at(end);
    head.eq_ignore_ascii_case(scheme).then(|| rest.trim_ascii())
}

/// Decodes a base64 token (standard alphabet, padding optional), at most `max` bytes.
pub(crate) fn decode_token(text: &[u8], max: usize) -> Option<Vec<u8>> {
    // Base64 expands 3 bytes into 4 characters.
    if text.len() / 4 > max / 3 + 1 {
        return None;
    }
    let engine = base64::engine::GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        base64::engine::GeneralPurposeConfig::new()
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
    );
    engine.decode(text).ok().filter(|t| t.len() <= max)
}

// ---------------------------------------------------------------------------------------------
// Token exchanges
// ---------------------------------------------------------------------------------------------

struct ExchangeInner {
    map: HashMap<(String, usize), (u64, Box<dyn TokenExchange>)>,
    seq: u64,
}

/// Token exchanges in progress, one per (session, extractor), bounded.
pub(crate) struct ExchangeTable {
    inner: Mutex<ExchangeInner>,
    capacity: usize,
}

impl std::fmt::Debug for ExchangeTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExchangeTable")
            .field("in_progress", &self.inner.lock().map.len())
            .field("capacity", &self.capacity)
            .finish()
    }
}

impl ExchangeTable {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(ExchangeInner {
                map: HashMap::new(),
                seq: 0,
            }),
            capacity: capacity.max(1),
        }
    }

    /// Feeds `token` to the exchange in progress for this connection and extractor, or to
    /// a new one. A token the exchange in progress refuses is offered to a fresh exchange
    /// too, so a client that starts over is served. Only a continuing exchange is kept.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn step(
        &self,
        factory: &dyn TokenExchangeFactory,
        mechanism: &Mechanism,
        service: &str,
        conn: &ConnInfo,
        extractor: usize,
        token: &[u8],
    ) -> TokenStep {
        let key = (conn.session_id.clone(), extractor);
        // Foreign code runs outside the lock.
        let existing = self.inner.lock().map.remove(&key).map(|(_, ex)| ex);
        let (step, keep) = match existing {
            Some(mut ex) => {
                let st = ex.step(token);
                if matches!(st, TokenStep::Failed { .. }) {
                    let mut fresh = factory.start(mechanism.clone(), service, conn);
                    let again = fresh.step(token);
                    if matches!(again, TokenStep::Failed { .. }) {
                        (st, None)
                    } else {
                        (again, Some(fresh))
                    }
                } else {
                    (st, Some(ex))
                }
            }
            None => {
                let mut ex = factory.start(mechanism.clone(), service, conn);
                let st = ex.step(token);
                (st, Some(ex))
            }
        };
        if let (TokenStep::Continue(_), Some(ex)) = (&step, keep) {
            let mut inner = self.inner.lock();
            if inner.map.len() >= self.capacity
                && let Some(oldest) = inner
                    .map
                    .iter()
                    .min_by_key(|(_, (seq, _))| *seq)
                    .map(|(k, _)| k.clone())
            {
                inner.map.remove(&oldest);
            }
            inner.seq = inner.seq.wrapping_add(1);
            let seq = inner.seq;
            inner.map.insert(key, (seq, ex));
        }
        step
    }

    /// Drops the exchanges of a session.
    pub(crate) fn end_session(&self, session: &str) {
        self.inner.lock().map.retain(|(s, _), _| s != session);
    }
}

// ---------------------------------------------------------------------------------------------
// Digest
// ---------------------------------------------------------------------------------------------

/// Parameters of a Digest response, values unquoted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DigestParams {
    pub username: Option<Vec<u8>>,
    pub realm: Option<Vec<u8>>,
    pub nonce: Option<Vec<u8>>,
    pub uri: Option<Vec<u8>>,
    pub response: Option<Vec<u8>>,
    pub algorithm: Option<Vec<u8>>,
    pub qop: Option<Vec<u8>>,
    pub nc: Option<Vec<u8>>,
    pub cnonce: Option<Vec<u8>>,
    pub userhash: Option<Vec<u8>>,
}

/// Most parameters read from one Digest header.
const MAX_DIGEST_PARAMS: usize = 32;

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Parses an `auth-param` list (`name=token` or `name="quoted"`, comma separated). `None`
/// when malformed or longer than [`MAX_DIGEST_PARAMS`] parameters.
pub(crate) fn parse_digest(params: &[u8]) -> Option<DigestParams> {
    let mut out = DigestParams::default();
    let mut i = 0usize;
    let mut count = 0usize;
    let at = |i: usize| params.get(i).copied();
    loop {
        while at(i).is_some_and(|b| b == b',' || b.is_ascii_whitespace()) {
            i += 1;
        }
        if i >= params.len() {
            break;
        }
        count += 1;
        if count > MAX_DIGEST_PARAMS {
            return None;
        }
        let start = i;
        while at(i).is_some_and(is_tchar) {
            i += 1;
        }
        let name = params.get(start..i)?.to_ascii_lowercase();
        if name.is_empty() {
            return None;
        }
        while at(i).is_some_and(|b| b == b' ' || b == b'\t') {
            i += 1;
        }
        if at(i) != Some(b'=') {
            return None;
        }
        i += 1;
        while at(i).is_some_and(|b| b == b' ' || b == b'\t') {
            i += 1;
        }
        let mut value = Vec::new();
        if at(i) == Some(b'"') {
            i += 1;
            loop {
                match at(i)? {
                    b'"' => {
                        i += 1;
                        break;
                    }
                    b'\\' => {
                        value.push(at(i + 1)?);
                        i += 2;
                    }
                    b => {
                        value.push(b);
                        i += 1;
                    }
                }
            }
        } else {
            let vs = i;
            while at(i).is_some_and(is_tchar) {
                i += 1;
            }
            value.extend_from_slice(params.get(vs..i)?);
        }
        let slot = match name.as_slice() {
            b"username" => &mut out.username,
            b"realm" => &mut out.realm,
            b"nonce" => &mut out.nonce,
            b"uri" => &mut out.uri,
            b"response" => &mut out.response,
            b"algorithm" => &mut out.algorithm,
            b"qop" => &mut out.qop,
            b"nc" => &mut out.nc,
            b"cnonce" => &mut out.cnonce,
            b"userhash" => &mut out.userhash,
            _ => continue,
        };
        // A repeated parameter makes the header ambiguous.
        if slot.is_some() {
            return None;
        }
        *slot = Some(value);
    }
    Some(out)
}

fn encode(enc: DigestEncodingSpec, raw: &[u8]) -> Vec<u8> {
    use base64::engine::general_purpose as gp;
    match enc {
        DigestEncodingSpec::Hex => hex::encode(raw).into_bytes(),
        DigestEncodingSpec::HexUpper => hex::encode_upper(raw).into_bytes(),
        DigestEncodingSpec::Base64 => gp::STANDARD.encode(raw).into_bytes(),
        DigestEncodingSpec::Base64Url => gp::URL_SAFE_NO_PAD.encode(raw).into_bytes(),
    }
}

fn decode(enc: DigestEncodingSpec, text: &[u8], max: usize) -> Option<Vec<u8>> {
    use base64::engine::general_purpose as gp;
    // Every encoding is at least one character per byte.
    if text.len() > max.saturating_mul(2).saturating_add(4) {
        return None;
    }
    match enc {
        DigestEncodingSpec::Hex | DigestEncodingSpec::HexUpper => hex::decode(text).ok(),
        DigestEncodingSpec::Base64 => gp::STANDARD.decode(text).ok(),
        DigestEncodingSpec::Base64Url => gp::URL_SAFE_NO_PAD.decode(text).ok(),
    }
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    match <hmac::Hmac<Sha256> as KeyInit>::new_from_slice(key) {
        Ok(mut m) => {
            for p in parts {
                m.update(p);
            }
            m.finalize().into_bytes().into()
        }
        Err(_) => [0u8; 32],
    }
}

/// Raw nonce: issue time (u64, big endian), then a keyed hash of the time, the extractor
/// and the realm, truncated so that the whole is `spec.bytes` long.
fn raw_nonce(
    key: &[u8],
    extractor: &str,
    realm: &[u8],
    ts: u64,
    spec: &DigestNonceSpec,
) -> Vec<u8> {
    let ts_b = ts.to_be_bytes();
    let mut mac = Vec::with_capacity(64);
    for block in [0u8, 1u8] {
        mac.extend_from_slice(&hmac(
            key,
            &[
                b"rshoney/digest-nonce\0",
                extractor.as_bytes(),
                b"\0",
                realm,
                b"\0",
                &ts_b,
                &[block],
            ],
        ));
    }
    let mut out = ts_b.to_vec();
    let want = spec.bytes.clamp(16, 64).saturating_sub(8);
    out.extend_from_slice(mac.get(..want).unwrap_or(&mac));
    out
}

/// A fresh nonce, encoded as the profile says.
pub(crate) fn issue_nonce(
    key: &[u8],
    extractor: &str,
    realm: &[u8],
    now: u64,
    spec: &DigestNonceSpec,
) -> Vec<u8> {
    encode(spec.encoding, &raw_nonce(key, extractor, realm, now, spec))
}

/// Verdict on a nonce a client sent back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NonceCheck {
    Valid,
    /// Issued here, but too old.
    Stale,
    /// Not issued here.
    Invalid,
}

/// Checks a nonce issued by [`issue_nonce`].
pub(crate) fn check_nonce(
    key: &[u8],
    extractor: &str,
    realm: &[u8],
    now: u64,
    spec: &DigestNonceSpec,
    text: &[u8],
) -> NonceCheck {
    let Some(raw) = decode(spec.encoding, text, 64) else {
        return NonceCheck::Invalid;
    };
    let Some(ts) = raw
        .get(..8)
        .and_then(|b| <[u8; 8]>::try_from(b).ok())
        .map(u64::from_be_bytes)
    else {
        return NonceCheck::Invalid;
    };
    if !ct_eq(&raw, &raw_nonce(key, extractor, realm, ts, spec)) {
        return NonceCheck::Invalid;
    }
    if ts > now || now.saturating_sub(ts) > spec.lifetime_secs {
        return NonceCheck::Stale;
    }
    NonceCheck::Valid
}

/// Constant-time equality (length is not secret).
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The algorithm a response names (`algorithm=` absent: MD5).
pub(crate) fn digest_algorithm(name: Option<&[u8]>) -> Option<DigestAuthAlgorithmSpec> {
    let Some(n) = name else {
        return Some(DigestAuthAlgorithmSpec::Md5);
    };
    let n = n.to_ascii_lowercase();
    match n.as_slice() {
        b"md5" => Some(DigestAuthAlgorithmSpec::Md5),
        b"md5-sess" => Some(DigestAuthAlgorithmSpec::Md5Sess),
        b"sha-256" => Some(DigestAuthAlgorithmSpec::Sha256),
        b"sha-256-sess" => Some(DigestAuthAlgorithmSpec::Sha256Sess),
        _ => None,
    }
}

/// Scheme name used in captured credentials.
pub(crate) fn digest_scheme_name(a: DigestAuthAlgorithmSpec) -> &'static str {
    match a {
        DigestAuthAlgorithmSpec::Md5 => "http-digest-md5",
        DigestAuthAlgorithmSpec::Md5Sess => "http-digest-md5-sess",
        DigestAuthAlgorithmSpec::Sha256 => "http-digest-sha-256",
        DigestAuthAlgorithmSpec::Sha256Sess => "http-digest-sha-256-sess",
    }
}

fn h(a: DigestAuthAlgorithmSpec, parts: &[&[u8]]) -> Vec<u8> {
    match a {
        DigestAuthAlgorithmSpec::Md5 | DigestAuthAlgorithmSpec::Md5Sess => {
            let mut d = Md5::new();
            for p in parts {
                d.update(p);
            }
            hex::encode(d.finalize()).into_bytes()
        }
        DigestAuthAlgorithmSpec::Sha256 | DigestAuthAlgorithmSpec::Sha256Sess => {
            let mut d = Sha256::new();
            for p in parts {
                d.update(p);
            }
            hex::encode(d.finalize()).into_bytes()
        }
    }
}

/// The `response` a client knowing `password` sends (RFC 7616 §3.4.1; RFC 2069 without
/// `qop`). `qop=auth-int` needs the whole entity body (`None` without it).
pub(crate) fn expected_response(
    a: DigestAuthAlgorithmSpec,
    p: &DigestParams,
    method: &[u8],
    password: &[u8],
    body: Option<&[u8]>,
) -> Option<Vec<u8>> {
    let user = p.username.as_deref()?;
    let realm = p.realm.as_deref().unwrap_or_default();
    let nonce = p.nonce.as_deref()?;
    let uri = p.uri.as_deref()?;
    let mut ha1 = h(a, &[user, b":", realm, b":", password]);
    if matches!(
        a,
        DigestAuthAlgorithmSpec::Md5Sess | DigestAuthAlgorithmSpec::Sha256Sess
    ) {
        let cnonce = p.cnonce.as_deref()?;
        ha1 = h(a, &[&ha1, b":", nonce, b":", cnonce]);
    }
    let ha2 = match p.qop.as_deref() {
        Some(q) if q.eq_ignore_ascii_case(b"auth-int") => {
            let hb = digest_body_hash(a, body?);
            h(a, &[method, b":", uri, b":", &hb])
        }
        _ => h(a, &[method, b":", uri]),
    };
    match p.qop.as_deref() {
        None => Some(h(a, &[&ha1, b":", nonce, b":", &ha2])),
        Some(q) if q.eq_ignore_ascii_case(b"auth") || q.eq_ignore_ascii_case(b"auth-int") => {
            let nc = p.nc.as_deref()?;
            let cnonce = p.cnonce.as_deref()?;
            Some(h(
                a,
                &[
                    &ha1, b":", nonce, b":", nc, b":", cnonce, b":", q, b":", &ha2,
                ],
            ))
        }
        Some(_) => None,
    }
}

/// `H(entity-body)` of `qop=auth-int`, lower-case hex.
pub(crate) fn digest_body_hash(a: DigestAuthAlgorithmSpec, body: &[u8]) -> Vec<u8> {
    h(a, &[body])
}

/// The quality of protection a Digest response names (`None`: absent; `Err`: unknown).
pub(crate) fn digest_qop(qop: Option<&[u8]>) -> Result<DigestQopSpec, ()> {
    match qop {
        None => Ok(DigestQopSpec::None),
        Some(q) if q.eq_ignore_ascii_case(b"auth") => Ok(DigestQopSpec::Auth),
        Some(q) if q.eq_ignore_ascii_case(b"auth-int") => Ok(DigestQopSpec::AuthInt),
        Some(_) => Err(()),
    }
}

/// Parses a nonce count: 1 to 8 hexadecimal digits (RFC 7616 writes 8), not zero.
pub(crate) fn parse_nc(nc: &[u8]) -> Option<u32> {
    if nc.is_empty() || nc.len() > 8 || !nc.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let n = u32::from_str_radix(std::str::from_utf8(nc).ok()?, 16).ok()?;
    (n > 0).then_some(n)
}

// ---------------------------------------------------------------------------------------------
// Nonce counts
// ---------------------------------------------------------------------------------------------

/// Verdict on a nonce count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NcCheck {
    /// Follows the rule; now recorded.
    Fresh,
    /// Already used, or not the next one (`sequential`).
    Replayed,
}

/// Last nonce count seen for each tracked nonce of one extractor, bounded: past
/// `capacity` nonces, the one first tracked is forgotten.
#[derive(Debug)]
pub(crate) struct NonceCounts {
    inner: Mutex<NcInner>,
    capacity: usize,
    mode: NonceCountModeSpec,
}

#[derive(Debug, Default)]
struct NcInner {
    last: HashMap<Vec<u8>, u32>,
    order: std::collections::VecDeque<Vec<u8>>,
}

impl NonceCounts {
    pub(crate) fn new(capacity: usize, mode: NonceCountModeSpec) -> Self {
        Self {
            inner: Mutex::new(NcInner::default()),
            capacity: capacity.max(1),
            mode,
        }
    }

    /// Checks `nc` for `nonce` and records it when fresh.
    pub(crate) fn check(&self, nonce: &[u8], nc: u32) -> NcCheck {
        let mut g = self.inner.lock();
        let fresh = match (g.last.get(nonce).copied(), self.mode) {
            (None, NonceCountModeSpec::Increasing) => true,
            (None, NonceCountModeSpec::Sequential) => nc == 1,
            (Some(last), NonceCountModeSpec::Increasing) => nc > last,
            (Some(last), NonceCountModeSpec::Sequential) => Some(nc) == last.checked_add(1),
        };
        if !fresh {
            return NcCheck::Replayed;
        }
        if let Some(slot) = g.last.get_mut(nonce) {
            *slot = nc;
            return NcCheck::Fresh;
        }
        while g.last.len() >= self.capacity {
            let Some(old) = g.order.pop_front() else {
                break;
            };
            g.last.remove(&old);
        }
        g.last.insert(nonce.to_vec(), nc);
        g.order.push_back(nonce.to_vec());
        NcCheck::Fresh
    }
}
