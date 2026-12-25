//! Proposal selection and the layout of the security association sent back, both driven by
//! the persona.

use crate::codec::{
    AttrValue, Attribute, ProposalV1, ProposalV2, SaV1, SaV2, TransformV1, TransformV2,
};
use crate::crypto::{DhGroup, EncrAlg, HashAlg, Integ};
use crate::persona::{
    CanonicalTransform, EchoOrEmpty, EchoOrZero, KeyLengthRule, LifetimeRule, NumberRule,
    SelectionOrder, SituationRule, TransformOrder, V1AttributeRule, V1Persona, V1SaResponse,
    V1TransformPolicy, V2Persona, V2ProposalPolicy,
};

use super::table::V1Suite;

/// IKEv1 attribute types (RFC 2409 Appendix A).
mod attr {
    pub const ENCRYPTION: u16 = 1;
    pub const HASH: u16 = 2;
    pub const AUTH_METHOD: u16 = 3;
    pub const GROUP: u16 = 4;
    pub const LIFE_TYPE: u16 = 11;
    pub const LIFE_DURATION: u16 = 12;
    pub const KEY_LENGTH: u16 = 14;
}

/// The selected IKEv1 transform.
#[derive(Clone, Copy, Debug)]
pub(crate) struct V1Choice {
    pub proposal: usize,
    pub transform: usize,
    pub suite: V1Suite,
}

/// With a canonical response rule a transform is judged as that rule writes it back: an
/// authentication method it does not know counts as its substitute, and a missing key length
/// as the default for the cipher.
fn v1_accepts(
    policy: &V1TransformPolicy,
    t: &TransformV1,
    canonical: Option<&CanonicalTransform>,
) -> Option<V1Suite> {
    if !policy.any_transform_id && !policy.transform_ids.contains(&t.transform_id) {
        return None;
    }
    let mut enc = None;
    let mut key_len = None;
    let mut hash = None;
    let mut auth = None;
    let mut group = None;
    let mut life_type: Option<u64> = None;
    for a in &t.attributes {
        let v = a.as_u64();
        match a.attr_type {
            attr::ENCRYPTION => enc = v,
            attr::KEY_LENGTH => key_len = v,
            attr::HASH => hash = v,
            attr::AUTH_METHOD => auth = v,
            attr::GROUP => group = v,
            attr::LIFE_TYPE => life_type = v,
            attr::LIFE_DURATION => {
                // Seconds (life type 1) are checked against the persona's maximum.
                if life_type == Some(1)
                    && let Some(max) = policy.max_lifetime_s
                    && v.is_none_or(|secs| secs > max)
                {
                    return None;
                }
            }
            _ => {
                if policy.reject_unknown_attributes {
                    return None;
                }
            }
        }
    }
    let (enc, hash, mut auth, group) = (enc?, hash?, auth?, group?);
    let offered_auth_method = auth;
    if let Some(rule) = canonical {
        if rule.key_length_zero_is_absent && key_len == Some(0) {
            key_len = None;
        }
        if !rule.known_auth_methods.contains(&auth) {
            auth = u64::from(rule.auth_method_otherwise);
        }
        key_len = key_len.or_else(|| {
            rule.key_length_when_absent
                .iter()
                .find(|d| d.cipher == enc)
                .map(|d| u64::from(d.bits))
        });
    }
    if !policy
        .encryption
        .iter()
        .any(|c| c.id == enc && c.key_length == key_len)
    {
        return None;
    }
    if !policy.hash.contains(&hash)
        || !policy.auth_method.contains(&auth)
        || !policy.group.contains(&group)
    {
        return None;
    }
    Some(V1Suite {
        encr: EncrAlg::from_ikev1(enc, key_len)?,
        hash: HashAlg::from_ikev1_hash(hash)?,
        auth_method: auth,
        offered_auth_method,
        group: DhGroup::from_id(u16::try_from(group).ok()?)?,
    })
}

/// Selects one IKEv1 transform from the client's security association.
pub(crate) fn select_v1(persona: &V1Persona, sa: &SaV1) -> Option<V1Choice> {
    let canonical = match &persona.sa_response.attributes {
        V1AttributeRule::Canonical(rule) => Some(rule),
        _ => None,
    };
    let candidates = || {
        sa.proposals
            .iter()
            .enumerate()
            .filter(|(_, p)| p.protocol_id == 1)
            .flat_map(|(pi, p)| {
                p.transforms
                    .iter()
                    .enumerate()
                    .map(move |(ti, t)| (pi, ti, t))
            })
    };
    match persona.selection {
        SelectionOrder::InitiatorOrder => candidates().find_map(|(pi, ti, t)| {
            persona
                .transforms
                .iter()
                .find_map(|pol| v1_accepts(pol, t, canonical))
                .map(|suite| V1Choice {
                    proposal: pi,
                    transform: ti,
                    suite,
                })
        }),
        SelectionOrder::ResponderOrder => persona.transforms.iter().find_map(|pol| {
            candidates().find_map(|(pi, ti, t)| {
                v1_accepts(pol, t, canonical).map(|suite| V1Choice {
                    proposal: pi,
                    transform: ti,
                    suite,
                })
            })
        }),
    }
}

/// The attributes of a [`V1AttributeRule::Canonical`] transform.
fn canonical_attributes(rule: &CanonicalTransform, client: &[Attribute]) -> Vec<Attribute> {
    let short = |attr_type: u16, v: u16| Attribute {
        attr_type,
        value: AttrValue::Short(v),
    };
    // The value that was judged: of an attribute given twice, the later one.
    let given = |t: u16| client.iter().rfind(|a| a.attr_type == t);
    // The duration that follows the life type "seconds", before any other life type.
    let seconds = client
        .iter()
        .skip_while(|a| !(a.attr_type == attr::LIFE_TYPE && a.as_u64() == Some(1)))
        .skip(1)
        .take_while(|a| a.attr_type != attr::LIFE_TYPE)
        .find(|a| a.attr_type == attr::LIFE_DURATION);
    let lifetime = seconds.cloned().or_else(|| {
        rule.lifetime_when_absent
            .map(|v| short(attr::LIFE_DURATION, v))
    });
    let cipher = given(attr::ENCRYPTION).and_then(Attribute::as_u64);
    let mut out = Vec::new();
    let mut seen = Vec::new();
    for t in &rule.order {
        if seen.contains(t) {
            continue;
        }
        seen.push(*t);
        let a = match *t {
            attr::LIFE_TYPE => lifetime.as_ref().map(|_| short(attr::LIFE_TYPE, 1)),
            attr::LIFE_DURATION => lifetime.clone().map(|mut a| {
                if rule.long_lifetime_truncated
                    && let AttrValue::Long(v) = &a.value
                    && let Some(tail) = v.len().checked_sub(4).and_then(|n| v.get(n..))
                {
                    a.value = AttrValue::Long(tail.to_vec());
                }
                a
            }),
            attr::KEY_LENGTH => given(*t)
                .filter(|a| !(rule.key_length_zero_is_absent && a.as_u64() == Some(0)))
                .cloned()
                .or_else(|| {
                    rule.key_length_when_absent
                        .iter()
                        .find(|d| Some(d.cipher) == cipher)
                        .map(|d| short(*t, d.bits))
                }),
            attr::AUTH_METHOD => given(*t).map(|a| match a.as_u64() {
                Some(m) if rule.known_auth_methods.contains(&m) => a.clone(),
                _ => short(*t, rule.auth_method_otherwise),
            }),
            _ => given(*t).cloned(),
        };
        out.extend(a.map(shortest));
    }
    out
}

/// The attribute in the shortest form that holds its number: type/value up to 16 bits, four
/// bytes up to 32. What is longer than that stays as it came.
fn shortest(a: Attribute) -> Attribute {
    let value = match a.as_u64() {
        Some(v) => match (u16::try_from(v), u32::try_from(v)) {
            (Ok(v), _) => AttrValue::Short(v),
            (_, Ok(v)) => AttrValue::Long(v.to_be_bytes().to_vec()),
            _ => a.value,
        },
        None => a.value,
    };
    Attribute {
        attr_type: a.attr_type,
        value,
    }
}

fn reserved<T: Default>(rule: EchoOrZero, v: T) -> T {
    match rule {
        EchoOrZero::Echo => v,
        EchoOrZero::Zero => T::default(),
    }
}

/// A proposal or transform number as it goes back.
fn echoed_number(rule: &V1SaResponse, number: u8) -> u8 {
    match rule.zero_number_as {
        Some(n) if number == 0 => n,
        _ => number,
    }
}

/// A proposal SPI as it goes back.
fn echoed_spi(rule: &V1SaResponse, spi: &[u8]) -> Vec<u8> {
    let Some(echo) = &rule.spi_echo else {
        return spi.to_vec();
    };
    let kept = u8::try_from(spi.len()).is_ok_and(|n| echo.lengths.contains(&n))
        && spi.iter().any(|b| *b != 0);
    if !kept {
        return Vec::new();
    }
    let mut out = spi.to_vec();
    out.resize(out.len().max(usize::from(echo.pad_to)), 0);
    out
}

/// The SA payload body sent back for an IKEv1 selection.
pub(crate) fn v1_response_sa(
    persona: &V1Persona,
    client: &SaV1,
    choice: &V1Choice,
) -> Option<SaV1> {
    let rule = &persona.sa_response;
    let cp: &ProposalV1 = client.proposals.get(choice.proposal)?;
    let ct: &TransformV1 = cp.transforms.get(choice.transform)?;
    let attributes = match &rule.attributes {
        V1AttributeRule::Echo => ct.attributes.clone(),
        V1AttributeRule::Canonical(rule) => canonical_attributes(rule, &ct.attributes),
        V1AttributeRule::Rebuild { order, lifetime } => {
            let mut out = Vec::new();
            for t in order {
                for a in ct.attributes.iter().filter(|a| a.attr_type == *t) {
                    match (a.attr_type, lifetime) {
                        (attr::LIFE_DURATION, LifetimeRule::Replace { seconds, long_form }) => {
                            out.push(Attribute {
                                attr_type: attr::LIFE_DURATION,
                                value: match (long_form, u16::try_from(*seconds)) {
                                    (false, Ok(v)) => AttrValue::Short(v),
                                    _ => AttrValue::Long(seconds.to_be_bytes().to_vec()),
                                },
                            });
                        }
                        _ => out.push(a.clone()),
                    }
                }
            }
            out
        }
    };
    let transform = TransformV1 {
        next: 0,
        reserved: reserved(rule.reserved, ct.reserved),
        number: match rule.transform_number {
            NumberRule::Echo => echoed_number(rule, ct.number),
            NumberRule::Fixed(n) => n,
        },
        transform_id: rule.transform_id.unwrap_or(ct.transform_id),
        reserved2: reserved(rule.reserved, ct.reserved2),
        attributes,
    };
    Some(SaV1 {
        doi: rule.doi.unwrap_or(client.doi),
        situation: match &rule.situation {
            SituationRule::Echo => client.situation.clone(),
            SituationRule::Fixed(b) => b.clone(),
        },
        proposals: vec![ProposalV1 {
            next: 0,
            reserved: reserved(rule.reserved, cp.reserved),
            number: echoed_number(rule, cp.number),
            protocol_id: cp.protocol_id,
            spi: match rule.proposal_spi {
                EchoOrEmpty::Echo => echoed_spi(rule, &cp.spi),
                EchoOrEmpty::Empty => Vec::new(),
            },
            declared_transforms: 1,
            transforms: vec![transform],
        }],
    })
}

/// The selected IKEv2 proposal: index of the client proposal and of each chosen transform.
#[derive(Clone, Copy, Debug)]
pub(crate) struct V2Choice {
    pub proposal: usize,
    pub encr: (EncrAlg, usize),
    pub prf: (HashAlg, usize),
    pub integ: Option<(Integ, usize)>,
    pub dh: (DhGroup, usize),
}

fn encr_ok(policy: &V2ProposalPolicy, t: &TransformV2) -> Option<EncrAlg> {
    let kl = t.key_length();
    policy
        .encr
        .iter()
        .find(|c| c.id == t.transform_id && c.key_length == kl)
        .and_then(|c| EncrAlg::from_ikev2(c.id, c.key_length))
}

/// Picks, for one transform type, a client transform acceptable to `accepts`. With
/// `prefer_client` the client's order wins; otherwise `rank` orders by persona preference.
fn pick<T: Copy>(
    p: &ProposalV2,
    ttype: u8,
    accepts: impl Fn(&TransformV2) -> Option<(T, usize)>,
    prefer_client: bool,
) -> Option<(T, usize)> {
    let mut found: Vec<(T, usize, usize)> = p
        .transforms
        .iter()
        .enumerate()
        .filter(|(_, t)| t.transform_type == ttype)
        .filter_map(|(i, t)| accepts(t).map(|(v, rank)| (v, rank, i)))
        .collect();
    if !prefer_client {
        found.sort_by_key(|(_, rank, i)| (*rank, *i));
    }
    found.first().map(|(v, _, i)| (*v, *i))
}

fn match_proposal(
    persona: &V2Persona,
    policy: &V2ProposalPolicy,
    p: &ProposalV2,
    idx: usize,
    ke_group: Option<u16>,
) -> Option<V2Choice> {
    if p.protocol_id != 1 {
        return None;
    }
    if persona.reject_other_transform_types {
        let none_offered = |ttype: u8| {
            p.transforms
                .iter()
                .any(|t| t.transform_type == ttype && t.transform_id == 0)
        };
        let tolerated = |ttype: u8| {
            (1..=4).contains(&ttype) || ((6..=12).contains(&ttype) && none_offered(ttype))
        };
        if p.transforms.iter().any(|t| !tolerated(t.transform_type)) {
            return None;
        }
    }
    let client_first = persona.selection == SelectionOrder::InitiatorOrder;
    // Only an encryption transform is described by a key length.
    let strict = persona
        .proposal_rules
        .as_ref()
        .is_some_and(|r| r.key_length_only_on_encryption);
    let unkeyed = |t: &TransformV2| !strict || t.key_length().is_none();
    let encr = pick(
        p,
        1,
        |t| {
            let alg = encr_ok(policy, t)?;
            let rank = policy
                .encr
                .iter()
                .position(|c| c.id == t.transform_id && c.key_length == t.key_length())?;
            Some((alg, rank))
        },
        client_first,
    )?;
    let prf = pick(
        p,
        2,
        |t| {
            let rank = policy.prf.iter().position(|x| *x == t.transform_id)?;
            unkeyed(t).then_some(())?;
            Some((HashAlg::from_ikev2_prf(t.transform_id)?, rank))
        },
        client_first,
    )?;
    let integ = if encr.0.is_aead() {
        None
    } else {
        Some(pick(
            p,
            3,
            |t| {
                let rank = policy.integ.iter().position(|x| *x == t.transform_id)?;
                unkeyed(t).then_some(())?;
                Some((Integ::from_id(t.transform_id)?, rank))
            },
            client_first,
        )?)
    };
    let dh_accepts = |t: &TransformV2| {
        let rank = policy.dh.iter().position(|x| *x == t.transform_id)?;
        unkeyed(t).then_some(())?;
        Some((DhGroup::from_id(t.transform_id)?, rank))
    };
    let ke_pick = ke_group
        .filter(|_| persona.accept_client_ke_group)
        .and_then(|g| {
            p.transforms
                .iter()
                .enumerate()
                .find(|(_, t)| t.transform_type == 4 && t.transform_id == g)
                .and_then(|(i, t)| dh_accepts(t).map(|(grp, _)| (grp, i)))
        });
    let dh = match ke_pick {
        Some(x) => x,
        None => pick(p, 4, dh_accepts, client_first)?,
    };
    Some(V2Choice {
        proposal: idx,
        encr,
        prf,
        integ,
        dh,
    })
}

/// Selects an IKE SA proposal. `ke_group` is the group of the client's KE payload.
pub(crate) fn select_v2(persona: &V2Persona, sa: &SaV2, ke_group: Option<u16>) -> Option<V2Choice> {
    match persona.selection {
        SelectionOrder::InitiatorOrder => sa.proposals.iter().enumerate().find_map(|(i, p)| {
            persona
                .proposals
                .iter()
                .find_map(|pol| match_proposal(persona, pol, p, i, ke_group))
        }),
        SelectionOrder::ResponderOrder => persona.proposals.iter().find_map(|pol| {
            sa.proposals
                .iter()
                .enumerate()
                .find_map(|(i, p)| match_proposal(persona, pol, p, i, ke_group))
        }),
    }
}

/// The SA payload body sent back for an IKEv2 selection.
pub(crate) fn v2_response_sa(
    persona: &V2Persona,
    client: &SaV2,
    choice: &V2Choice,
) -> Option<SaV2> {
    let rule = &persona.sa_response;
    let cp = client.proposals.get(choice.proposal)?;
    let mut chosen: Vec<usize> = vec![choice.encr.1, choice.prf.1, choice.dh.1];
    if let Some((_, i)) = choice.integ {
        chosen.push(i);
    }
    chosen.sort_unstable();
    let mut picked: Vec<&TransformV2> = chosen
        .iter()
        .filter_map(|i| cp.transforms.get(*i))
        .collect();
    match &rule.transform_order {
        TransformOrder::ClientOrder => {}
        TransformOrder::Fixed(order) => {
            picked.sort_by_key(|t| {
                order
                    .iter()
                    .position(|x| *x == t.transform_type)
                    .unwrap_or(usize::MAX)
            });
        }
    }
    let n = picked.len();
    let transforms = picked
        .into_iter()
        .enumerate()
        .map(|(i, t)| TransformV2 {
            last: if i.saturating_add(1) == n { 0 } else { 3 },
            reserved: reserved(rule.reserved, t.reserved),
            transform_type: t.transform_type,
            reserved2: reserved(rule.reserved, t.reserved2),
            transform_id: t.transform_id,
            attributes: match rule.key_length {
                KeyLengthRule::Echo => t.attributes.clone(),
                KeyLengthRule::Only => t
                    .attributes
                    .iter()
                    .filter(|a| a.attr_type == 14)
                    .cloned()
                    .collect(),
                KeyLengthRule::OnlyShort => t
                    .attributes
                    .iter()
                    .filter(|a| a.attr_type == 14)
                    .take(1)
                    .map(|a| match a.as_u64().map(u16::try_from) {
                        Some(Ok(v)) => Attribute {
                            attr_type: 14,
                            value: AttrValue::Short(v),
                        },
                        _ => a.clone(),
                    })
                    .collect(),
                KeyLengthRule::Short => t
                    .attributes
                    .iter()
                    .map(|a| match (a.attr_type, a.as_u64().map(u16::try_from)) {
                        (14, Some(Ok(v))) => Attribute {
                            attr_type: 14,
                            value: AttrValue::Short(v),
                        },
                        _ => a.clone(),
                    })
                    .collect(),
            },
        })
        .collect::<Vec<_>>();
    Some(SaV2 {
        proposals: vec![ProposalV2 {
            last: 0,
            reserved: reserved(rule.reserved, cp.reserved),
            number: cp.number,
            protocol_id: cp.protocol_id,
            spi: match rule.proposal_spi {
                EchoOrEmpty::Echo => cp.spi.clone(),
                EchoOrEmpty::Empty => Vec::new(),
            },
            declared_transforms: u8::try_from(transforms.len()).unwrap_or(u8::MAX),
            transforms,
        }],
    })
}
