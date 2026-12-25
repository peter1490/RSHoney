//! TLS 1.3 PSK resumption (RFC 8446 §4.2.11 and §4.6.1): the `pre_shared_key` extension, the
//! binders, and which offered ticket the persona lets us accept.

use std::time::UNIX_EPOCH;

use rsh_base::Env;

use crate::codec::Reader;
use crate::codes::ext;
use crate::conn::Fail;
use crate::crypto::{HashAlg, ct_eq, derive_secret, hkdf_expand_label, hkdf_extract, hmac};
use crate::error::TlsErrorKind;
use crate::hello::ClientHelloInfo;
use crate::persona::{SessionRules, TicketUse, TlsPersona};
use crate::session::{SessionCache, SessionKey};
use crate::suites::{self, SuiteInfo};

/// RFC 8446 §4.6.1: no ticket is honoured for longer than seven days.
const MAX_LIFETIME_SECS: u32 = 604_800;

/// `PskKeyExchangeMode.psk_dhe_ke`, the only mode this server resumes with.
const PSK_DHE_KE: u8 = 1;

/// One `PskIdentity` of the client's offer.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct OfferedPsk<'a> {
    pub identity: &'a [u8],
    pub obfuscated_age: u32,
}

/// The parsed `pre_shared_key` extension of a ClientHello.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct OfferedPsks<'a> {
    pub identities: Vec<OfferedPsk<'a>>,
    pub binders: Vec<&'a [u8]>,
    /// Length of the binder list with its own length prefix: the bytes a binder does not
    /// cover (the extension is the last thing in the hello).
    pub binders_len: usize,
}

/// Parses the extension body. `None` unless it is exactly two well-formed lists of the same,
/// non-zero length.
pub(crate) fn parse_offered(body: &[u8]) -> Option<OfferedPsks<'_>> {
    let mut r = Reader::new(body);
    let mut list = Reader::new(r.vec16()?);
    let mut identities = Vec::new();
    while !list.is_empty() {
        let identity = list.vec16()?;
        let age = list.take(4)?.try_into().ok()?;
        if identity.is_empty() {
            return None;
        }
        identities.push(OfferedPsk {
            identity,
            obfuscated_age: u32::from_be_bytes(age),
        });
    }
    let binders_len = r.remaining();
    let mut list = Reader::new(r.vec16()?);
    let mut binders = Vec::new();
    while !list.is_empty() {
        let binder = list.vec8()?;
        if binder.len() < 32 {
            return None;
        }
        binders.push(binder);
    }
    (r.is_empty() && !identities.is_empty() && identities.len() == binders.len()).then_some(
        OfferedPsks {
            identities,
            binders,
            binders_len,
        },
    )
}

/// `resumption_master_secret` from the handshake secret and the transcript hash through the
/// client's Finished.
pub(crate) fn resumption_master_secret(
    hash: HashAlg,
    handshake_secret: &[u8],
    th_client_finished: &[u8],
) -> Vec<u8> {
    let zeros = vec![0u8; hash.output_len()];
    let derived = derive_secret(hash, handshake_secret, b"derived", &hash.hash(&[]));
    let master = hkdf_extract(hash, &derived, &zeros);
    derive_secret(hash, &master, b"res master", th_client_finished)
}

/// The PSK behind the ticket with this nonce.
pub(crate) fn ticket_psk(hash: HashAlg, resumption_master: &[u8], nonce: &[u8]) -> Vec<u8> {
    hkdf_expand_label(
        hash,
        resumption_master,
        b"resumption",
        nonce,
        hash.output_len(),
    )
}

/// The binder of a resumption PSK over the transcript hash of the truncated hello.
pub(crate) fn binder(hash: HashAlg, psk: &[u8], truncated_hash: &[u8]) -> Vec<u8> {
    let early = hkdf_extract(hash, &[], psk);
    let binder_key = derive_secret(hash, &early, b"res binder", &hash.hash(&[]));
    let finished_key = hkdf_expand_label(hash, &binder_key, b"finished", &[], hash.output_len());
    hmac(hash, &finished_key, &[truncated_hash])
}

/// Seconds a chain of resumptions may span, counted from its full handshake (0: no limit).
fn chain_lifetime(rules: &SessionRules) -> u64 {
    u64::from(
        rules
            .tls13_session_lifetime
            .unwrap_or_else(|| rules.tls13_ticket_lifetime.min(MAX_LIFETIME_SECS)),
    )
}

/// The `ticket_lifetime` of a ticket issued at `now_ms` in a chain begun at `origin_ms`: what
/// is left of the chain, in whole seconds elapsed, never more than a first ticket gets.
pub(crate) fn remaining_lifetime(rules: &SessionRules, origin_ms: u64, now_ms: u64) -> u32 {
    let chain = chain_lifetime(rules);
    if chain == 0 {
        return rules.tls13_ticket_lifetime;
    }
    let left = chain.saturating_sub(now_ms.saturating_sub(origin_ms) / 1000);
    u32::try_from(left)
        .unwrap_or(u32::MAX)
        .min(rules.tls13_ticket_lifetime)
}

/// Milliseconds since the Unix epoch as the environment sees it.
pub(crate) fn unix_millis(env: &dyn Env) -> u64 {
    env.now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// A PSK the handshake resumes with.
pub(crate) struct Accepted {
    /// `selected_identity`.
    pub index: u16,
    pub psk: Vec<u8>,
    /// When the full handshake behind this ticket was, Unix milliseconds.
    pub origin_ms: u64,
    /// The `max_fragment_length` code of the session the ticket stands for.
    pub max_fragment: Option<u8>,
}

/// What [`select`] looks at.
pub(crate) struct Offer<'a> {
    pub persona: &'a TlsPersona,
    pub cache: Option<&'a SessionCache>,
    pub env: &'a dyn Env,
    pub hello: &'a ClientHelloInfo,
    /// The hello as a handshake message.
    pub hello_raw: &'a [u8],
    /// Transcript before this hello (empty, or what a HelloRetryRequest left).
    pub transcript: &'a [u8],
    /// The cipher suite chosen for this handshake.
    pub suite: &'static SuiteInfo,
}

/// What a hello offering a pre-shared key must hold, whether or not the key is then used
/// (RFC 8446 §4.2.9 and §4.2.11): `pre_shared_key` last, and `psk_key_exchange_modes`.
pub(crate) fn check_offer_shape(persona: &TlsPersona, hello: &ClientHelloInfo) -> Result<(), Fail> {
    if !hello.has_extension(ext::PRE_SHARED_KEY) {
        return Ok(());
    }
    if hello.extensions.last().map(|e| e.ext_type.0) != Some(ext::PRE_SHARED_KEY) {
        return Err(Fail::react(
            TlsErrorKind::BadPreSharedKey,
            &persona.reactions.bad_psk,
        ));
    }
    if !hello.has_extension(ext::PSK_KEY_EXCHANGE_MODES) {
        return Err(Fail::react(
            TlsErrorKind::MissingExtension {
                ext_type: crate::codes::ExtensionType(ext::PSK_KEY_EXCHANGE_MODES),
            },
            &persona.reactions.missing_extension,
        ));
    }
    Ok(())
}

/// Looks at a hello that may offer PSKs. `Ok(None)`: continue with a full handshake. The
/// caller has checked that the persona resumes at all.
pub(crate) fn select(offer: &Offer<'_>) -> Result<Option<Accepted>, Fail> {
    let Offer {
        persona,
        cache,
        env,
        hello,
        hello_raw,
        transcript,
        suite,
    } = *offer;
    let Some(body) = hello.extension(ext::PRE_SHARED_KEY) else {
        return Ok(None);
    };
    let bad = || Fail::react(TlsErrorKind::BadPreSharedKey, &persona.reactions.bad_psk);
    check_offer_shape(persona, hello)?;
    let offered = parse_offered(body).ok_or_else(bad)?;
    let Some(cache) = cache else {
        return Ok(None);
    };
    if !hello.psk_key_exchange_modes.contains(&PSK_DHE_KE) {
        return Ok(None);
    }
    let rules = &persona.sessions;
    let lifetime = u64::from(rules.tls13_ticket_lifetime.min(MAX_LIFETIME_SECS));
    let chain = chain_lifetime(rules);
    let now_ms = unix_millis(env);
    for (index, identity) in offered.identities.iter().enumerate() {
        let key = SessionKey::Ticket13(identity.identity);
        let Some(session) = cache.get(key) else {
            continue;
        };
        let Some(ticket) = session.ticket13 else {
            continue;
        };
        if session.persona != persona.name
            || (session.sni != hello.sni && !rules.tls13_resume_under_other_name)
            || suites::lookup(session.suite).is_none_or(|s| s.prf != suite.prf)
        {
            continue;
        }
        let age_ms = now_ms.saturating_sub(ticket.issued_ms);
        let chain_over =
            chain != 0 && now_ms.saturating_sub(ticket.origin_ms) > chain.saturating_mul(1000);
        if age_ms > lifetime.saturating_mul(1000) || chain_over {
            cache.remove(key);
            continue;
        }
        if let Some(tolerance) = rules.tls13_ticket_age_tolerance_ms {
            let claimed = identity.obfuscated_age.wrapping_sub(ticket.age_add);
            if age_ms.abs_diff(u64::from(claimed)) > u64::from(tolerance) {
                continue;
            }
        }
        // Only the holder of the PSK can produce its binder.
        let covered = hello_raw
            .len()
            .checked_sub(offered.binders_len)
            .and_then(|n| hello_raw.get(..n))
            .ok_or_else(bad)?;
        let truncated = [transcript, covered].concat();
        let expected = binder(suite.prf, &session.master, &suite.prf.hash(&truncated));
        if !offered
            .binders
            .get(index)
            .is_some_and(|b| ct_eq(b, &expected))
        {
            return Err(Fail::react(
                TlsErrorKind::BadPskBinder,
                &persona.reactions.bad_psk_binder,
            ));
        }
        #[cfg(test)]
        hooks::before_claim();
        if rules.tls13_ticket_use == TicketUse::SingleUse && cache.take(key).is_none() {
            // Another connection used it first.
            continue;
        }
        return Ok(Some(Accepted {
            index: u16::try_from(index).map_err(|_| bad())?,
            psk: session.master,
            origin_ms: ticket.origin_ms,
            max_fragment: session.max_fragment,
        }));
    }
    Ok(None)
}

/// Lets a test act between the verification of a ticket and its use, where another connection
/// with the same ticket may run.
#[cfg(test)]
pub(crate) mod hooks {
    use std::cell::RefCell;

    type Hook = Box<dyn FnOnce()>;

    thread_local!(static BEFORE_CLAIM: RefCell<Option<Hook>> = const { RefCell::new(None) });

    pub(crate) fn at_next_claim(hook: impl FnOnce() + 'static) {
        BEFORE_CLAIM.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    pub(super) fn before_claim() {
        if let Some(hook) = BEFORE_CLAIM.with(|h| h.borrow_mut().take()) {
            hook();
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::parse_offered;

    /// An extension body with the given identity and binder lengths.
    fn body(identities: &[usize], binders: &[usize]) -> Vec<u8> {
        let mut ids = Vec::new();
        for &n in identities {
            ids.extend_from_slice(&(n as u16).to_be_bytes());
            ids.extend(std::iter::repeat_n(7, n));
            ids.extend_from_slice(&[0, 0, 0, 1]);
        }
        let mut list = Vec::new();
        for &n in binders {
            list.push(n as u8);
            list.extend(std::iter::repeat_n(9, n));
        }
        let mut out = (ids.len() as u16).to_be_bytes().to_vec();
        out.extend(ids);
        out.extend_from_slice(&(list.len() as u16).to_be_bytes());
        out.extend(list);
        out
    }

    #[test]
    fn well_formed_and_malformed_offers() {
        let good = body(&[3, 200], &[32, 48]);
        let parsed = parse_offered(&good).expect("parses");
        assert_eq!(parsed.identities.len(), 2);
        assert_eq!(parsed.identities[1].identity.len(), 200);
        assert_eq!(parsed.identities[0].obfuscated_age, 1);
        assert_eq!(parsed.binders_len, 2 + 33 + 49);
        for bad in [
            body(&[], &[]),
            body(&[3], &[]),
            body(&[3], &[32, 32]),
            body(&[3, 3], &[32]),
            body(&[0], &[32]),
            body(&[3], &[31]),
            [good.as_slice(), &[0]].concat(),
        ] {
            assert_eq!(parse_offered(&bad), None, "{bad:?}");
        }
        for len in 0..good.len() {
            assert_eq!(parse_offered(&good[..len]), None, "truncated at {len}");
        }
    }

    proptest! {
        #[test]
        fn parser_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
            if let Some(offered) = parse_offered(&bytes) {
                prop_assert!(offered.binders_len <= bytes.len());
            }
        }

        #[test]
        fn parser_survives_mutations(at in 0usize..300, value in any::<u8>()) {
            let mut bytes = body(&[40, 9], &[32, 32]);
            if let Some(b) = bytes.get_mut(at) {
                *b = value;
            }
            let _ = parse_offered(&bytes);
        }
    }
}
