//! The n-fold function of RFC 3961 §5.1 (port of the reference algorithm by byte).

fn gcd(mut a: usize, mut b: usize) -> usize {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

/// n-folds `input` to `out_len` octets. Empty input or output yields zeros.
pub fn nfold(input: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = vec![0u8; out_len];
    let inb = input.len();
    if inb == 0 || out_len == 0 {
        return out;
    }
    let lcm = inb / gcd(inb, out_len) * out_len;
    let inbits = inb * 8;
    let mut acc: u32 = 0;
    for i in (0..lcm).rev() {
        let msbit = ((inbits - 1) + (inbits + 13) * (i / inb) + ((inb - (i % inb)) << 3)) % inbits;
        // msbit < inbits, so m < inb.
        let m = msbit >> 3;
        let hi = input.get(inb - 1 - m).copied().unwrap_or(0);
        let lo = input.get((inb - m) % inb).copied().unwrap_or(0);
        let word = (u32::from(hi) << 8) | u32::from(lo);
        acc += (word >> ((msbit & 7) + 1)) & 0xff;
        if let Some(o) = out.get_mut(i % out_len) {
            acc += u32::from(*o);
            *o = (acc & 0xff) as u8;
        }
        acc >>= 8;
    }
    if acc != 0 {
        for o in out.iter_mut().rev() {
            acc += u32::from(*o);
            *o = (acc & 0xff) as u8;
            acc >>= 8;
        }
    }
    out
}
