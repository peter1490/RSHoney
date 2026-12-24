//! The digits `fpconv_dtoa` gives a double, which the reference writes every double with:
//! Grisu2, which is shortest for nearly every number and one digit longer for a few.

/// Power of ten of the first entry of [`POWERS`].
const FIRST: i32 = -348;
/// Powers of ten between two entries.
const STEP: i32 = 8;
/// The binary exponent a scaled number ends in.
const EXP_MAX: i32 = -32;
const EXP_MIN: i32 = -60;

const HIDDEN: u64 = 0x0010_0000_0000_0000;

/// `10^(FIRST + STEP * i)` as a normalised 64-bit fraction and its binary exponent.
const POWERS: [(u64, i32); 87] = [
    (0xfa8fd5a0081c0288, -1220),
    (0xbaaee17fa23ebf76, -1193),
    (0x8b16fb203055ac76, -1166),
    (0xcf42894a5dce35ea, -1140),
    (0x9a6bb0aa55653b2d, -1113),
    (0xe61acf033d1a45df, -1087),
    (0xab70fe17c79ac6ca, -1060),
    (0xff77b1fcbebcdc4f, -1034),
    (0xbe5691ef416bd60c, -1007),
    (0x8dd01fad907ffc3c, -980),
    (0xd3515c2831559a83, -954),
    (0x9d71ac8fada6c9b5, -927),
    (0xea9c227723ee8bcb, -901),
    (0xaecc49914078536d, -874),
    (0x823c12795db6ce57, -847),
    (0xc21094364dfb5637, -821),
    (0x9096ea6f3848984f, -794),
    (0xd77485cb25823ac7, -768),
    (0xa086cfcd97bf97f4, -741),
    (0xef340a98172aace5, -715),
    (0xb23867fb2a35b28e, -688),
    (0x84c8d4dfd2c63f3b, -661),
    (0xc5dd44271ad3cdba, -635),
    (0x936b9fcebb25c996, -608),
    (0xdbac6c247d62a584, -582),
    (0xa3ab66580d5fdaf6, -555),
    (0xf3e2f893dec3f126, -529),
    (0xb5b5ada8aaff80b8, -502),
    (0x87625f056c7c4a8b, -475),
    (0xc9bcff6034c13053, -449),
    (0x964e858c91ba2655, -422),
    (0xdff9772470297ebd, -396),
    (0xa6dfbd9fb8e5b88f, -369),
    (0xf8a95fcf88747d94, -343),
    (0xb94470938fa89bcf, -316),
    (0x8a08f0f8bf0f156b, -289),
    (0xcdb02555653131b6, -263),
    (0x993fe2c6d07b7fac, -236),
    (0xe45c10c42a2b3b06, -210),
    (0xaa242499697392d3, -183),
    (0xfd87b5f28300ca0e, -157),
    (0xbce5086492111aeb, -130),
    (0x8cbccc096f5088cc, -103),
    (0xd1b71758e219652c, -77),
    (0x9c40000000000000, -50),
    (0xe8d4a51000000000, -24),
    (0xad78ebc5ac620000, 3),
    (0x813f3978f8940984, 30),
    (0xc097ce7bc90715b3, 56),
    (0x8f7e32ce7bea5c70, 83),
    (0xd5d238a4abe98068, 109),
    (0x9f4f2726179a2245, 136),
    (0xed63a231d4c4fb27, 162),
    (0xb0de65388cc8ada8, 189),
    (0x83c7088e1aab65db, 216),
    (0xc45d1df942711d9a, 242),
    (0x924d692ca61be758, 269),
    (0xda01ee641a708dea, 295),
    (0xa26da3999aef774a, 322),
    (0xf209787bb47d6b85, 348),
    (0xb454e4a179dd1877, 375),
    (0x865b86925b9bc5c2, 402),
    (0xc83553c5c8965d3d, 428),
    (0x952ab45cfa97a0b3, 455),
    (0xde469fbd99a05fe3, 481),
    (0xa59bc234db398c25, 508),
    (0xf6c69a72a3989f5c, 534),
    (0xb7dcbf5354e9bece, 561),
    (0x88fcf317f22241e2, 588),
    (0xcc20ce9bd35c78a5, 614),
    (0x98165af37b2153df, 641),
    (0xe2a0b5dc971f303a, 667),
    (0xa8d9d1535ce3b396, 694),
    (0xfb9b7cd9a4a7443c, 720),
    (0xbb764c4ca7a44410, 747),
    (0x8bab8eefb6409c1a, 774),
    (0xd01fef10a657842c, 800),
    (0x9b10a4e5e9913129, 827),
    (0xe7109bfba19c0c9d, 853),
    (0xac2820d9623bf429, 880),
    (0x80444b5e7aa7cf85, 907),
    (0xbf21e44003acdd2d, 933),
    (0x8e679c2f5e44ff8f, 960),
    (0xd433179d9c8cb841, 986),
    (0x9e19db92b4e31ba9, 1013),
    (0xeb96bf6ebadf77d9, 1039),
    (0xaf87023b9bf0ee6b, 1066),
];

#[derive(Clone, Copy)]
struct Fp {
    frac: u64,
    exp: i32,
}

/// The product, rounded to 64 bits.
fn multiply(a: Fp, b: Fp) -> Fp {
    let product = u128::from(a.frac) * u128::from(b.frac);
    #[allow(clippy::cast_possible_truncation)]
    let frac = ((product + (1 << 63)) >> 64) as u64;
    Fp {
        frac,
        exp: a.exp + b.exp + 64,
    }
}

/// The number as a fraction and an exponent.
fn split(v: f64) -> Fp {
    let bits = v.to_bits();
    let frac = bits & (HIDDEN - 1);
    let exp = i32::try_from(bits >> 52 & 0x7ff).unwrap_or(0);
    if exp == 0 {
        Fp { frac, exp: -1074 }
    } else {
        Fp {
            frac: frac + HIDDEN,
            exp: exp - 1075,
        }
    }
}

/// The halfway points to the neighbouring doubles, both with the exponent of the upper.
fn boundaries(v: Fp) -> (Fp, Fp) {
    let mut upper = Fp {
        frac: (v.frac << 1) + 1,
        exp: v.exp - 1,
    };
    while upper.frac & (HIDDEN << 1) == 0 {
        upper.frac <<= 1;
        upper.exp -= 1;
    }
    upper.frac <<= 10;
    upper.exp -= 10;
    let shift = if v.frac == HIDDEN { 2 } else { 1 };
    let mut lower = Fp {
        frac: (v.frac << shift) - 1,
        exp: v.exp - shift,
    };
    lower.frac <<= (lower.exp - upper.exp).clamp(0, 63);
    lower.exp = upper.exp;
    (lower, upper)
}

fn normalize(mut v: Fp) -> Fp {
    let shift = v.frac.leading_zeros();
    v.frac <<= shift.min(63);
    v.exp -= i32::try_from(shift).unwrap_or(0);
    v
}

/// The power of ten that brings `exp` into the range digits are made in, and which it is.
fn cached_power(exp: i32) -> Option<(Fp, i32)> {
    let approximate = (-f64::from(exp + 87) * 0.301_029_995_663_981_14).trunc();
    #[allow(clippy::cast_possible_truncation)]
    let mut i = (approximate as i32 - FIRST) / STEP;
    for _ in 0..POWERS.len() {
        let &(frac, e) = POWERS.get(usize::try_from(i).ok()?)?;
        let current = exp + e + 64;
        if current < EXP_MIN {
            i += 1;
        } else if current > EXP_MAX {
            i -= 1;
        } else {
            return Some((Fp { frac, exp: e }, FIRST + i * STEP));
        }
    }
    None
}

/// Moves the last digit towards the number itself.
fn round(digits: &mut [u8], delta: u64, mut rest: u64, unit: u64, distance: u64) {
    while rest < distance
        && delta - rest >= unit
        && (rest + unit < distance || distance - rest > rest.wrapping_add(unit) - distance)
    {
        if let Some(last) = digits.last_mut() {
            *last = last.wrapping_sub(1);
        }
        rest += unit;
    }
}

/// The digits of a finite positive number and the power of ten of the last of them; `None`
/// for any other number.
pub(crate) fn digits(v: f64) -> Option<(String, i32)> {
    if !(v.is_finite() && v > 0.0) {
        return None;
    }
    let number = split(v);
    let (lower, upper) = boundaries(number);
    let number = normalize(number);
    let (power, k) = cached_power(upper.exp)?;
    let number = multiply(number, power);
    let mut upper = multiply(upper, power);
    let mut lower = multiply(lower, power);
    lower.frac += 1;
    upper.frac -= 1;

    let distance = upper.frac.wrapping_sub(number.frac);
    let mut delta = upper.frac.wrapping_sub(lower.frac);
    let shift = u32::try_from(-upper.exp).ok().filter(|&s| s < 64)?;
    let one = 1u64 << shift;
    let mut whole = upper.frac >> shift;
    let mut fraction = upper.frac & (one - 1);
    let mut out: Vec<u8> = Vec::with_capacity(20);
    let mut kappa = 10i32;
    let mut divisor = 1_000_000_000u64;
    let done = |out: Vec<u8>, kappa: i32| {
        let exponent = kappa - k;
        String::from_utf8(out).ok().map(|d| (d, exponent))
    };
    while kappa > 0 {
        let digit = whole / divisor;
        if digit != 0 || !out.is_empty() {
            out.push(b'0' + u8::try_from(digit).ok()?);
        }
        whole -= digit * divisor;
        kappa -= 1;
        let rest = (whole << shift).wrapping_add(fraction);
        if rest <= delta {
            round(&mut out, delta, rest, divisor << shift, distance);
            return done(out, kappa);
        }
        divisor /= 10;
    }
    let mut unit = 10u64;
    while out.len() < 24 {
        fraction = fraction.wrapping_mul(10);
        delta = delta.wrapping_mul(10);
        kappa -= 1;
        let digit = fraction >> shift;
        if digit != 0 || !out.is_empty() {
            out.push(b'0' + u8::try_from(digit).ok()?);
        }
        fraction &= one - 1;
        if fraction < delta {
            round(&mut out, delta, fraction, one, distance.wrapping_mul(unit));
            return done(out, kappa);
        }
        unit = unit.wrapping_mul(10);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::digits;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(20_000))]

        #[test]
        fn the_digits_read_back_as_the_number(bits in any::<u64>()) {
            let v = f64::from_bits(bits).abs();
            prop_assume!(v.is_finite() && v > 0.0);
            let (d, e) = digits(v).expect("digits of a positive number");
            prop_assert!(d.len() <= 18 && !d.starts_with('0'), "{}", d);
            let back: f64 = format!("{d}e{e}").parse().expect("a number");
            prop_assert_eq!(back.to_bits(), v.to_bits());
        }
    }
}
