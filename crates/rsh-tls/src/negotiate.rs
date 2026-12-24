//! Negotiation decisions shared by TLS ≤ 1.2 and TLS 1.3. Every choice follows the persona's
//! lists and preference rules; nothing here encodes a product's behaviour.

use crate::codec::Writer;
use crate::codes::{ext, level, scsv};
use crate::conn::{Conn, Fail};
use crate::error::TlsErrorKind;
use crate::hello::ClientHelloInfo;
use crate::identity::{CertifiedKey, IdentityEntry, ServerIdentity};
use crate::keys::KeyKind;
use crate::persona::{
    ExtensionRule, MissingSignatureAlgorithms, MissingSupportedGroups, Preference, Reaction,
    SniAck, TlsPersona, UnofferedCurve, When,
};
use crate::suites::{self, Auth, Kx, SuiteInfo};
use crate::{codes, kx};

/// Orders the intersection of `ours` and `theirs` by whoever has preference. The result is no
/// longer than `ours`, however often `theirs` repeats a value: what is done with each value of
/// it, going through the client's lists again included, stays in proportion to the hello.
pub(crate) fn ordered_common(ours: &[u16], theirs: &[u16], pref: Preference) -> Vec<u16> {
    match pref {
        Preference::Server => ours
            .iter()
            .copied()
            .filter(|v| theirs.contains(v))
            .collect(),
        Preference::Client => {
            let mut common = Vec::new();
            for v in theirs {
                if ours.contains(v) && !common.contains(v) {
                    common.push(*v);
                }
            }
            common
        }
    }
}

/// Chooses the protocol version. `None`: no common version.
pub(crate) fn select_version(persona: &TlsPersona, ch: &ClientHelloInfo) -> Option<u16> {
    let tls13_enabled = persona.accepts_version(0x0304);
    if tls13_enabled && ch.supports_versions_ext() {
        let client: Vec<u16> = ch.supported_versions.iter().map(|v| v.0).collect();
        let skip_13 = persona.tls13_without_common_suite
            == crate::persona::Tls13WithoutSuite::NextVersion
            && !persona.cipher_suites.iter().any(|c| {
                crate::suites::lookup(c.0).is_some_and(|s| s.kx == crate::suites::Kx::Tls13)
                    && ch.offers_suite(c.0)
            });
        return persona
            .versions
            .iter()
            .map(|v| v.0)
            .filter(|v| !(skip_13 && *v == 0x0304))
            .find(|v| (0x0301..=0x0304).contains(v) && client.contains(v));
    }
    let legacy = ch.legacy_version.0;
    persona
        .versions
        .iter()
        .map(|v| v.0)
        .filter(|v| (0x0301..=0x0303).contains(v) && *v <= legacy)
        .max()
}

/// Picks the identity entry for the client's SNI, applying `sni.on_unknown`. Returns the
/// entry, whether the name matched, and a warning alert to send before the server's flight.
pub(crate) fn pick_identity<'i>(
    persona: &TlsPersona,
    identity: &'i ServerIdentity,
    ch: &ClientHelloInfo,
) -> Result<(&'i IdentityEntry, bool, Option<u8>), Fail> {
    let (entry, matched) = identity
        .select(ch.sni.as_deref())
        .ok_or_else(|| Fail::internal("identity has no default entry", persona))?;
    let mut warning = None;
    if let Some(name) = &ch.sni
        && !matched
    {
        let kind = TlsErrorKind::UnknownSni { name: name.clone() };
        warning = reaction_outcome(&persona.sni.on_unknown, kind)?;
    }
    Ok((entry, matched, warning))
}

/// Picks the identity entry for the client's SNI, applying `sni.on_unknown`.
pub(crate) fn select_identity<'i, S: rsh_base::Io>(
    conn: &mut Conn<'_, S>,
    identity: &'i ServerIdentity,
    ch: &ClientHelloInfo,
) -> Result<(&'i IdentityEntry, bool), Fail> {
    let (entry, matched, warning) = pick_identity(conn.persona, identity, ch)?;
    if let Some(d) = warning {
        conn.queue_warning_alert(d)?;
    }
    Ok((entry, matched))
}

/// The outcome of a reaction that may let the handshake continue: `continue` (no alert), a
/// warning alert (its description, to send before the server's flight), or the end of the
/// handshake.
pub(crate) fn reaction_outcome(
    reaction: &Reaction,
    kind: TlsErrorKind,
) -> Result<Option<u8>, Fail> {
    match reaction {
        Reaction::Continue => Ok(None),
        Reaction::Alert {
            level: l,
            description,
            ..
        } if *l == level::WARNING => Ok(Some(description.0)),
        other => Err(Fail::react(kind, other)),
    }
}

/// Chooses the ALPN protocol, applying `alpn.on_no_overlap`.
pub(crate) fn select_alpn<S: rsh_base::Io>(
    conn: &mut Conn<'_, S>,
    ch: &ClientHelloInfo,
) -> Result<Option<Vec<u8>>, Fail> {
    let (pick, warning) = pick_alpn(conn.persona, ch)?;
    if let Some(d) = warning {
        conn.queue_warning_alert(d)?;
    }
    Ok(pick)
}

/// Whether a renegotiating hello still reaches `version`, read as [`select_version`] reads the
/// first one: only a persona with TLS 1.3 looks at `supported_versions`.
pub(crate) fn offers_version(persona: &TlsPersona, ch: &ClientHelloInfo, version: u16) -> bool {
    if persona.accepts_version(0x0304) && ch.supports_versions_ext() {
        ch.supported_versions.iter().any(|v| v.0 == version)
    } else {
        ch.legacy_version.0 >= version
    }
}

/// Chooses the ALPN protocol, applying `alpn.on_no_overlap`. Returns the protocol and a
/// warning alert to send before the server's flight.
pub(crate) fn pick_alpn(
    persona: &TlsPersona,
    ch: &ClientHelloInfo,
) -> Result<(Option<Vec<u8>>, Option<u8>), Fail> {
    let rules = &persona.alpn;
    if rules.protocols.is_empty() || !ch.has_extension(ext::ALPN) {
        return Ok((None, None));
    }
    let ours: Vec<&[u8]> = rules.protocols.iter().map(|p| p.as_bytes()).collect();
    let pick = match rules.preference {
        Preference::Server => ours
            .iter()
            .find(|p| ch.alpn_raw.iter().any(|c| c == *p))
            .map(|p| p.to_vec()),
        Preference::Client => ch
            .alpn_raw
            .iter()
            .find(|c| ours.contains(&c.as_slice()))
            .cloned(),
    };
    let mut warning = None;
    if pick.is_none() {
        if let Some(fallback) = &rules.fallback {
            return Ok((Some(fallback.as_bytes().to_vec()), None));
        }
        warning = reaction_outcome(&rules.on_no_overlap, TlsErrorKind::NoAlpnOverlap)?;
    }
    Ok((pick, warning))
}

/// Groups both sides support among those `usable` accepts, in negotiation order.
fn common_groups_with(
    persona: &TlsPersona,
    ch: &ClientHelloInfo,
    usable: fn(u16) -> bool,
    order: Preference,
) -> Vec<u16> {
    let ours: Vec<u16> = persona
        .groups
        .iter()
        .map(|g| g.0)
        .filter(|g| usable(*g))
        .collect();
    let theirs: Vec<u16> = ch.supported_groups.iter().map(|g| g.0).collect();
    ordered_common(&ours, &theirs, order)
}

/// Whether the ServerHello (or EncryptedExtensions) acknowledges the client's `server_name`;
/// `matched` says the name is one the identity carries.
pub(crate) fn acknowledges_name(persona: &TlsPersona, ch: &ClientHelloInfo, matched: bool) -> bool {
    let named = match persona.sni.ack {
        SniAck::Matched => matched,
        // Also a name no identity can carry: a space, a control byte or bytes beyond ASCII.
        SniAck::Any => ch.sni.is_some() || ch.oddities.sni_unprintable,
    };
    named || (persona.sni.ack_empty_name && ch.oddities.sni_empty)
}

/// Whose order decides among groups of equal standing.
pub(crate) fn equal_order(persona: &TlsPersona) -> Preference {
    persona
        .equal_group_preference
        .unwrap_or(persona.group_preference)
}

/// TLS 1.3 groups both sides support (elliptic curves, RFC 7919 groups and ML-KEM
/// hybrids), in negotiation order.
pub(crate) fn common_groups(persona: &TlsPersona, ch: &ClientHelloInfo) -> Vec<u16> {
    common_groups_with(persona, ch, kx::is_implemented, persona.group_preference)
}

/// TLS ≤ 1.2 ECDHE group. Without `supported_groups` the server may use any group
/// (RFC 4492 §4); the first implemented persona curve is used.
pub(crate) fn select_group_12(persona: &TlsPersona, ch: &ClientHelloInfo) -> Option<u16> {
    if !ch.has_extension(ext::SUPPORTED_GROUPS) {
        if persona.tls12_missing_supported_groups == MissingSupportedGroups::NoEcdhe {
            return None;
        }
        return persona.groups.iter().map(|g| g.0).find(|g| kx::is_ec(*g));
    }
    common_groups_with(persona, ch, kx::is_ec, equal_order(persona))
        .first()
        .copied()
}

/// TLS ≤ 1.2 DHE parameters (RFC 7919 §4 when the persona negotiates finite-field groups).
/// `None`: no DHE suite may be selected.
pub(crate) fn select_dh_params(
    persona: &TlsPersona,
    ch: &ClientHelloInfo,
    suite: &SuiteInfo,
) -> Option<kx::DhParams> {
    let dhe = persona.dhe.as_ref()?;
    if dhe.negotiate_ffdhe {
        let client_ff = ch.supported_groups.iter().any(|g| kx::in_ffdhe_range(g.0));
        if client_ff {
            let common = common_groups_with(persona, ch, kx::is_ffdhe, equal_order(persona));
            if let Some(g) = common.first() {
                return kx::DhParams::named(*g);
            }
            if dhe.on_no_common_ffdhe == crate::persona::NoCommonFfdhe::SkipDhe {
                return None;
            }
        }
    }
    let anonymous = (suite.auth == Auth::Anon)
        .then(|| {
            let bits = suite.bulk.strength_bits();
            dhe.anonymous
                .iter()
                .find(|a| a.max_key_bits.is_none_or(|max| bits <= max))
        })
        .flatten();
    anonymous.map_or(&dhe.params, |a| &a.params).resolve().ok()
}

/// How a TLS ≤ 1.2 `ServerKeyExchange` is signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sig12 {
    /// TLS 1.0/1.1: MD5‖SHA-1 (RSA) or SHA-1 (ECDSA), no scheme field.
    Legacy,
    Scheme(u16),
}

/// Signature scheme for a TLS 1.2 `ServerKeyExchange` with `key`.
pub(crate) fn select_sig_12(
    persona: &TlsPersona,
    ch: &ClientHelloInfo,
    ck: &CertifiedKey,
    version: u16,
) -> Option<Sig12> {
    if version < 0x0303 {
        return Some(Sig12::Legacy);
    }
    let ours: Vec<u16> = persona.signature_schemes.iter().map(|s| s.0).collect();
    if !ch.has_extension(ext::SIGNATURE_ALGORITHMS) {
        return match persona.tls12_missing_signature_algorithms {
            MissingSignatureAlgorithms::AssumeSha1 => {
                Some(Sig12::Scheme(if ck.key.is_rsa() { 0x0201 } else { 0x0203 }))
            }
            MissingSignatureAlgorithms::FirstSupported => ours
                .iter()
                .copied()
                .find(|s| ck.key.supports_scheme(*s, version))
                .map(Sig12::Scheme),
            MissingSignatureAlgorithms::Refuse | MissingSignatureAlgorithms::RefuseHandshake => {
                None
            }
        };
    }
    let theirs: Vec<u16> = ch.signature_algorithms.iter().map(|s| s.0).collect();
    ordered_common(&ours, &theirs, persona.signature_preference)
        .into_iter()
        .find(|s| ck.key.supports_scheme(*s, version))
        .map(Sig12::Scheme)
}

/// Result of TLS ≤ 1.2 suite selection.
pub(crate) struct Choice12<'i> {
    pub suite: &'static SuiteInfo,
    pub cert: &'i CertifiedKey,
    pub group: Option<u16>,
    pub sig: Option<Sig12>,
    /// Finite-field parameters of a DHE suite.
    pub dh: Option<kx::DhParams>,
}

/// Chooses a TLS ≤ 1.2 cipher suite with a usable certificate, group and signature.
pub(crate) fn select_suite_12<'i>(
    persona: &TlsPersona,
    ch: &ClientHelloInfo,
    entry: &'i IdentityEntry,
    version: u16,
) -> Option<Choice12<'i>> {
    let ours: Vec<u16> = persona.cipher_suites.iter().map(|s| s.0).collect();
    let theirs: Vec<u16> = ch
        .cipher_suites
        .iter()
        .map(|s| s.0)
        .filter(|s| *s != scsv::EMPTY_RENEGOTIATION_INFO && *s != scsv::FALLBACK)
        .collect();
    for code in ordered_common(&ours, &theirs, persona.cipher_preference) {
        let Some(suite) = suites::lookup(code) else {
            continue;
        };
        if !suite.usable_in(version) || suite.kx == Kx::Tls13 {
            continue;
        }
        // An anonymous suite authenticates nothing: any entry stands for "no certificate".
        let anonymous = suite.auth == Auth::Anon;
        let Some(cert) = (if anonymous {
            entry.keys.first()
        } else {
            entry.key_of(suite.auth == Auth::Rsa)
        }) else {
            continue;
        };
        if persona.tls12_certificate_needs_signature
            && !anonymous
            && version >= 0x0303
            && ch.has_extension(ext::SIGNATURE_ALGORITHMS)
            && select_sig_12(persona, ch, cert, version).is_none()
        {
            continue;
        }
        if persona.tls12_unoffered_ecdsa_curve == UnofferedCurve::Skip
            && !anonymous
            && ch.has_extension(ext::SUPPORTED_GROUPS)
            && let Some(curve) = cert.key.curve()
            && !ch.supported_groups.iter().any(|g| g.0 == curve)
        {
            continue;
        }
        match suite.kx {
            Kx::Rsa => {
                return Some(Choice12 {
                    suite,
                    cert,
                    group: None,
                    sig: None,
                    dh: None,
                });
            }
            Kx::Dhe => {
                let Some(dh) = select_dh_params(persona, ch, suite) else {
                    continue;
                };
                let sig = select_sig_12(persona, ch, cert, version);
                if sig.is_none() && !anonymous {
                    continue;
                }
                return Some(Choice12 {
                    suite,
                    cert,
                    group: dh.group,
                    sig: sig.filter(|_| !anonymous),
                    dh: Some(dh),
                });
            }
            Kx::Ecdhe => {
                let Some(group) = select_group_12(persona, ch) else {
                    continue;
                };
                let sig = select_sig_12(persona, ch, cert, version);
                if sig.is_none() && !anonymous {
                    continue;
                }
                return Some(Choice12 {
                    suite,
                    cert,
                    group: Some(group),
                    sig: sig.filter(|_| !anonymous),
                    dh: None,
                });
            }
            Kx::Tls13 => continue,
        }
    }
    None
}

/// Chooses the TLS 1.3 cipher suite.
pub(crate) fn select_suite_13(
    persona: &TlsPersona,
    ch: &ClientHelloInfo,
) -> Option<&'static SuiteInfo> {
    let ours: Vec<u16> = persona.cipher_suites.iter().map(|s| s.0).collect();
    let theirs: Vec<u16> = ch.cipher_suites.iter().map(|s| s.0).collect();
    ordered_common(&ours, &theirs, persona.cipher_preference)
        .into_iter()
        .filter_map(suites::lookup)
        .find(|s| s.kx == Kx::Tls13)
}

/// Chooses the TLS 1.3 `CertificateVerify` scheme and the key that produces it.
pub(crate) fn select_sig_13<'i>(
    persona: &TlsPersona,
    ch: &ClientHelloInfo,
    entry: &'i IdentityEntry,
) -> Option<(u16, &'i CertifiedKey)> {
    let ours: Vec<u16> = persona.signature_schemes.iter().map(|s| s.0).collect();
    let theirs: Vec<u16> = ch.signature_algorithms.iter().map(|s| s.0).collect();
    for scheme in ordered_common(&ours, &theirs, persona.signature_preference) {
        if let Some(k) = entry
            .keys
            .iter()
            .find(|k| k.key.supports_scheme(scheme, 0x0304))
        {
            return Some((scheme, k));
        }
    }
    None
}

/// Whether an ECDSA certificate is available (for documentation of choices).
#[allow(dead_code)]
pub(crate) fn has_ecdsa(entry: &IdentityEntry) -> bool {
    entry.has_kind(KeyKind::EcdsaP256) || entry.has_kind(KeyKind::EcdsaP384)
}

/// Whether the client "offered" an extension for the purpose of a [`When::IfOffered`] rule.
pub(crate) fn offered(ch: &ClientHelloInfo, t: u16) -> bool {
    if t == ext::RENEGOTIATION_INFO && ch.offers_suite(scsv::EMPTY_RENEGOTIATION_INFO) {
        return true;
    }
    ch.has_extension(t)
}

/// Builds an extension list in persona order. `body` returns the body when the engine
/// condition of the type holds (the [`When`] condition is checked here).
pub(crate) fn build_extensions(
    rules: &[ExtensionRule],
    ch: &ClientHelloInfo,
    body: impl FnMut(&ExtensionRule) -> Option<Vec<u8>>,
) -> Vec<(u16, Vec<u8>)> {
    build_extensions_carrying(rules, ch, None, body)
}

/// [`build_extensions`] for a resumed handshake: the type `carried` over from the session
/// counts as offered, whatever the hello says.
pub(crate) fn build_extensions_carrying(
    rules: &[ExtensionRule],
    ch: &ClientHelloInfo,
    carried: Option<u16>,
    mut body: impl FnMut(&ExtensionRule) -> Option<Vec<u8>>,
) -> Vec<(u16, Vec<u8>)> {
    let mut out = Vec::new();
    for rule in rules {
        let t = rule.ext_type.0;
        if rule.when == When::IfOffered && !offered(ch, t) && carried != Some(t) {
            continue;
        }
        if let Some(b) = body(rule) {
            out.push((t, b));
        }
    }
    out
}

/// Encodes an extension block (`extensions<0..2^16-1>`).
pub(crate) fn encode_extensions(w: &mut Writer, exts: &[(u16, Vec<u8>)]) {
    w.vec16(|w| {
        for (t, b) in exts {
            w.u16(*t).vec16(|w| {
                w.bytes(b);
            });
        }
    });
}

/// Body of an ALPN extension carrying one protocol.
pub(crate) fn alpn_body(proto: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.vec16(|w| {
        w.vec8(|w| {
            w.bytes(proto);
        });
    });
    w.finish().unwrap_or_default()
}

/// Body of a `supported_groups` extension with the persona's list.
pub(crate) fn groups_body(persona: &TlsPersona) -> Vec<u8> {
    let mut w = Writer::new();
    w.vec16(|w| {
        for g in &persona.groups {
            w.u16(g.0);
        }
    });
    w.finish().unwrap_or_default()
}

/// Negotiated `max_fragment_length` (RFC 6066): the client's code if valid.
pub(crate) fn max_fragment_code(ch: &ClientHelloInfo) -> Option<u8> {
    ch.max_fragment_length.filter(|c| (1..=4).contains(c))
}

/// Plaintext size for a `max_fragment_length` code.
pub(crate) fn max_fragment_size(code: u8) -> usize {
    match code {
        1 => 512,
        2 => 1024,
        3 => 2048,
        _ => 4096,
    }
}

/// The client's `record_size_limit` (RFC 8449), if valid.
pub(crate) fn client_record_size_limit(ch: &ClientHelloInfo) -> Option<usize> {
    let b = ch.extension(ext::RECORD_SIZE_LIMIT)?;
    let v: [u8; 2] = b.try_into().ok()?;
    let v = usize::from(u16::from_be_bytes(v));
    (v >= 64).then_some(v)
}

/// `TLS_FALLBACK_SCSV` check (RFC 7507).
pub(crate) fn is_inappropriate_fallback(
    persona: &TlsPersona,
    ch: &ClientHelloInfo,
    version: u16,
) -> bool {
    persona.downgrade.honor_fallback_scsv
        && ch.offers_suite(scsv::FALLBACK)
        && persona.max_version().is_some_and(|max| version < max)
}

/// The RFC 8446 §4.1.3 downgrade sentinel for `version`, if one applies.
pub(crate) fn downgrade_sentinel(persona: &TlsPersona, version: u16) -> Option<[u8; 8]> {
    if !persona.downgrade.sentinel {
        return None;
    }
    let max = persona.max_version()?;
    if max >= 0x0304 && version == 0x0303 {
        Some(*b"DOWNGRD\x01")
    } else if max >= 0x0303 && version < 0x0303 {
        Some(*b"DOWNGRD\x00")
    } else {
        None
    }
}

/// Display name of a version for [`rsh_base::TlsSummary`].
pub(crate) fn version_name(v: u16) -> String {
    codes::ProtocolVersion(v).to_string()
}
