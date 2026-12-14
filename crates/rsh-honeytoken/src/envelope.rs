//! The self-describing envelope: what a token encodes, and how it is sealed.
//!
//! ```text
//!   payload = placement ‖ discriminator code ‖ issue-week bucket      (tier-dependent widths)
//!   tag     = HMAC(K_tag, domain, n, tier, payload)  truncated to (capacity − payload) bits
//!   x       = payload ‖ tag                          (x < 2^capacity ≤ n)
//!   value   = PRP_{K_prp, domain}(x)  over [0, n)     (n = number of strings the format allows)
//! ```
//!
//! `capacity = floor(log2 n)`. Every bit the format can hold beyond the payload goes to the
//! tag, so a long session id carries an 80-bit tag while a human-looking password carries
//! whatever is left after a 10-bit placement field. A random or modified candidate verifies
//! with probability at most `2^-tag_bits`; the payload is hidden from anyone without the key.

use num_bigint::BigUint;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::keys::{DerivedKeys, expand};
use crate::prp::{Prp, fixed_width, mask};

/// Unix time of week zero for issue buckets: Monday 2024-01-01T00:00:00Z.
pub const WEEK_EPOCH_UNIX: u64 = 1_704_067_200;
/// Seconds per issue bucket.
pub const SECONDS_PER_WEEK: u64 = 604_800;

/// Issue week (weeks since [`WEEK_EPOCH_UNIX`]) of a Unix time; 0 before the epoch.
pub fn week_of(unix: u64) -> u32 {
    u32::try_from(unix.saturating_sub(WEEK_EPOCH_UNIX) / SECONDS_PER_WEEK).unwrap_or(u32::MAX)
}

/// Unix time at which week `week` starts.
pub fn week_start(week: u32) -> u64 {
    WEEK_EPOCH_UNIX.saturating_add(u64::from(week).saturating_mul(SECONDS_PER_WEEK))
}

/// Field widths of an envelope. Chosen per carrier from the format's capacity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    /// 32-bit placement, 32-bit discriminator, 16-bit week, tag ≥ 64 (needs 144 bits).
    Full,
    /// 24-bit placement, 16-bit discriminator, 8-bit week, tag ≥ 48 (needs 96 bits).
    Standard,
    /// 16-bit placement, 12-bit discriminator, 4-bit week, tag ≥ 32 (needs 64 bits).
    Compact,
    /// 12-bit placement, 6-bit discriminator, no week, tag ≥ 24 (needs 42 bits).
    Small,
    /// 10-bit placement, no discriminator, no week, tag ≥ 20 (needs 30 bits).
    Micro,
}

impl Tier {
    /// All tiers, largest first.
    pub const ALL: [Tier; 5] = [
        Tier::Full,
        Tier::Standard,
        Tier::Compact,
        Tier::Small,
        Tier::Micro,
    ];

    /// Width of the placement field.
    pub const fn placement_bits(self) -> u32 {
        match self {
            Tier::Full => 32,
            Tier::Standard => 24,
            Tier::Compact => 16,
            Tier::Small => 12,
            Tier::Micro => 10,
        }
    }

    /// Width of the discriminator field.
    pub const fn disc_bits(self) -> u32 {
        match self {
            Tier::Full => 32,
            Tier::Standard => 16,
            Tier::Compact => 12,
            Tier::Small => 6,
            Tier::Micro => 0,
        }
    }

    /// Width of the issue-week field (the week modulo `2^bits`).
    pub const fn week_bits(self) -> u32 {
        match self {
            Tier::Full => 16,
            Tier::Standard => 8,
            Tier::Compact => 4,
            Tier::Small | Tier::Micro => 0,
        }
    }

    /// Smallest tag this tier accepts.
    pub const fn min_tag_bits(self) -> u32 {
        match self {
            Tier::Full => 64,
            Tier::Standard => 48,
            Tier::Compact => 32,
            Tier::Small => 24,
            Tier::Micro => 20,
        }
    }

    /// Total payload width.
    pub const fn payload_bits(self) -> u32 {
        self.placement_bits() + self.disc_bits() + self.week_bits()
    }

    /// Largest placement id this tier can hold.
    pub const fn max_placement(self) -> u32 {
        ((1u64 << self.placement_bits()) - 1) as u32
    }
}

/// The envelope layout of one carrier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Layout {
    /// Field widths.
    pub tier: Tier,
    /// `floor(log2 n)` of the carrier's domain.
    pub capacity_bits: u32,
    /// Authentication bits: `capacity_bits − payload_bits`.
    pub tag_bits: u32,
}

impl Layout {
    /// Picks the largest tier that fits `capacity_bits` with a tag of at least
    /// `max(tier minimum, min_tag_bits)`, or checks a `forced` tier.
    pub fn select(capacity_bits: u32, forced: Option<Tier>, min_tag_bits: u32) -> Option<Layout> {
        let fits = |t: Tier| {
            let need = t.payload_bits() + t.min_tag_bits().max(min_tag_bits);
            capacity_bits >= need
        };
        let tier = match forced {
            Some(t) => fits(t).then_some(t)?,
            None => Tier::ALL.into_iter().find(|t| fits(*t))?,
        };
        Some(Layout {
            tier,
            capacity_bits,
            tag_bits: capacity_bits - tier.payload_bits(),
        })
    }

    /// Smallest capacity any tier accepts under `min_tag_bits`.
    pub fn min_capacity(min_tag_bits: u32) -> u32 {
        Tier::ALL
            .iter()
            .map(|t| t.payload_bits() + t.min_tag_bits().max(min_tag_bits))
            .min()
            .unwrap_or(30)
    }
}

/// The attribution a token carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Payload {
    pub(crate) placement: u32,
    /// 0 = no discriminator.
    pub(crate) disc: u32,
    /// Issue week modulo `2^week_bits`.
    pub(crate) week: u32,
}

impl Payload {
    fn pack(self, tier: Tier) -> u128 {
        let d = tier.disc_bits();
        let w = tier.week_bits();
        (u128::from(self.placement) << (d + w))
            | (u128::from(self.disc) << w)
            | u128::from(self.week)
    }

    fn unpack(v: u128, tier: Tier) -> Self {
        let d = tier.disc_bits();
        let w = tier.week_bits();
        let field = |shift: u32, bits: u32| -> u32 {
            if bits == 0 {
                return 0;
            }
            let m = (1u128 << bits) - 1;
            u32::try_from((v >> shift) & m).unwrap_or(0)
        };
        Self {
            placement: field(d + w, tier.placement_bits()),
            disc: field(w, d),
            week: field(0, w),
        }
    }

    fn fits(self, tier: Tier) -> bool {
        let ok = |v: u32, bits: u32| bits >= 32 || u64::from(v) < (1u64 << bits);
        ok(self.placement, tier.placement_bits())
            && ok(self.disc, tier.disc_bits())
            && ok(self.week, tier.week_bits())
    }
}

fn tier_byte(t: Tier) -> u8 {
    match t {
        Tier::Full => 1,
        Tier::Standard => 2,
        Tier::Compact => 3,
        Tier::Small => 4,
        Tier::Micro => 5,
    }
}

fn tag(keys: &DerivedKeys, domain: &[u8], n: &BigUint, layout: Layout, packed: u128) -> BigUint {
    let bits = u64::from(layout.tag_bits);
    let len = usize::try_from(bits.div_ceil(8)).unwrap_or(0);
    let bytes = expand(
        &keys.tag,
        &[
            b"tag",
            domain,
            &n.to_bytes_be(),
            &[tier_byte(layout.tier)],
            &packed.to_be_bytes(),
        ],
        len,
    );
    let excess = (len as u64).saturating_mul(8).saturating_sub(bits);
    BigUint::from_bytes_be(&bytes) >> excess
}

fn prp(keys: &DerivedKeys, domain: &[u8], n: &BigUint, layout: Layout) -> Option<Prp> {
    Prp::new(&keys.prp, &[b"prp", domain, &[tier_byte(layout.tier)]], n)
}

/// Seals `payload` into a value of `[0, n)`. `None` if the payload does not fit the tier or
/// the permutation cannot be built (domain too small): callers validate first.
pub(crate) fn seal(
    keys: &DerivedKeys,
    domain: &[u8],
    n: &BigUint,
    layout: Layout,
    payload: Payload,
) -> Option<BigUint> {
    if !payload.fits(layout.tier) {
        return None;
    }
    let packed = payload.pack(layout.tier);
    let t = tag(keys, domain, n, layout, packed);
    let x = (BigUint::from(packed) << layout.tag_bits) | t;
    prp(keys, domain, n, layout)?.encrypt(&x)
}

/// Opens a candidate value. `None` unless it was sealed by `keys` for this domain and layout.
pub(crate) fn open(
    keys: &DerivedKeys,
    domain: &[u8],
    n: &BigUint,
    layout: Layout,
    value: &BigUint,
) -> Option<Payload> {
    let x = prp(keys, domain, n, layout)?.decrypt(value)?;
    if x.bits() > u64::from(layout.capacity_bits) {
        return None;
    }
    let tag_bits = u64::from(layout.tag_bits);
    let got = &x & mask(tag_bits);
    let packed_big = &x >> tag_bits;
    let digits = packed_big.to_u64_digits();
    if digits.len() > 2 {
        return None;
    }
    let lo = u128::from(digits.first().copied().unwrap_or(0));
    let hi = u128::from(digits.get(1).copied().unwrap_or(0));
    let packed = (hi << 64) | lo;
    let want = tag(keys, domain, n, layout, packed);
    let a = fixed_width(&got, tag_bits);
    let b = fixed_width(&want, tag_bits);
    if !bool::from(a.ct_eq(&b)) {
        return None;
    }
    Some(Payload::unpack(packed, layout.tier))
}

/// Reconstructs the full issue week from its truncated bucket: the latest week not after
/// `now_week` congruent to `bucket` modulo `2^bits`. `None` when the tier has no week field.
pub fn reconstruct_week(bucket: u32, bits: u32, now_week: u32) -> Option<u32> {
    if bits == 0 {
        return None;
    }
    if bits >= 32 {
        return Some(bucket);
    }
    let modulus = 1u64 << bits;
    let now = u64::from(now_week);
    let diff = (now + modulus - (u64::from(bucket) % modulus)) % modulus;
    u32::try_from(now.checked_sub(diff)?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{KeyEntry, KeyId, KeyState, Keyring};

    fn keys() -> DerivedKeys {
        let e = KeyEntry::from_secret(KeyId(1), &[9; 32], KeyState::Active, 0).unwrap();
        Keyring::new(vec![e]).unwrap().derived()[0].clone()
    }

    #[test]
    fn tier_selection() {
        assert_eq!(Layout::select(128, None, 20).unwrap().tier, Tier::Standard);
        assert_eq!(Layout::select(128, None, 20).unwrap().tag_bits, 80);
        assert_eq!(Layout::select(240, None, 20).unwrap().tier, Tier::Full);
        assert_eq!(Layout::select(80, None, 20).unwrap().tier, Tier::Compact);
        assert_eq!(Layout::select(45, None, 20).unwrap().tier, Tier::Small);
        assert_eq!(Layout::select(35, None, 20).unwrap().tier, Tier::Micro);
        assert!(Layout::select(29, None, 20).is_none());
        assert!(Layout::select(35, None, 32).is_none());
        assert_eq!(
            Layout::select(240, Some(Tier::Micro), 20).unwrap().tag_bits,
            230
        );
        assert!(Layout::select(50, Some(Tier::Full), 20).is_none());
        assert_eq!(Layout::min_capacity(20), 30);
    }

    #[test]
    fn seal_open_round_trip_and_tamper() {
        let k = keys();
        let n = BigUint::from(16u8).pow(32);
        let layout = Layout::select(128, None, 20).unwrap();
        let p = Payload {
            placement: 77,
            disc: 5,
            week: 200,
        };
        let v = seal(&k, b"d", &n, layout, p).unwrap();
        assert_eq!(open(&k, b"d", &n, layout, &v), Some(p));
        assert_eq!(open(&k, b"other", &n, layout, &v), None);
        for bit in [0u64, 1, 50, 127] {
            let flipped = &v ^ (BigUint::from(1u8) << bit);
            if flipped < n {
                assert_eq!(open(&k, b"d", &n, layout, &flipped), None);
            }
        }
    }

    #[test]
    fn payload_bounds() {
        let k = keys();
        let n = BigUint::from(1u8) << 40u32;
        let layout = Layout::select(40, None, 20).unwrap();
        assert_eq!(layout.tier, Tier::Micro);
        let ok = Payload {
            placement: 1023,
            disc: 0,
            week: 0,
        };
        assert!(seal(&k, b"d", &n, layout, ok).is_some());
        let too_big = Payload {
            placement: 1024,
            disc: 0,
            week: 0,
        };
        assert!(seal(&k, b"d", &n, layout, too_big).is_none());
    }

    #[test]
    fn week_reconstruction() {
        assert_eq!(reconstruct_week(5, 4, 100), Some(85));
        assert_eq!(reconstruct_week(100 % 16, 4, 100), Some(100));
        assert_eq!(reconstruct_week(3, 0, 100), None);
        assert_eq!(reconstruct_week(15, 4, 3), None);
        assert_eq!(week_of(WEEK_EPOCH_UNIX + SECONDS_PER_WEEK * 3 + 5), 3);
        assert_eq!(week_start(3), WEEK_EPOCH_UNIX + SECONDS_PER_WEEK * 3);
    }
}
