//! Integer and byte-string helpers from the Utilities section of the spec.

/// Returns the `n`-byte big-endian encoding of `x`.
///
/// # Panics
/// If `n > 8` or `x >= 2**(8*n)`.
pub fn to_bytes(x: u64, n: usize) -> Vec<u8> {
    assert!(n <= 8 && (n == 8 || x >> (8 * n) == 0));
    x.to_be_bytes()[8 - n..].to_vec()
}

/// Returns the integer whose big-endian encoding is `s`.
///
/// # Panics
/// If `s` is longer than 8 bytes.
pub fn from_bytes(s: &[u8]) -> u64 {
    assert!(s.len() <= 8);
    s.iter().fold(0, |acc, &b| (acc << 8) | u64::from(b))
}

/// Decomposes the leading `out_len * b` bits of `x` into `out_len` integers of
/// `b` bits each. Missing trailing bits of a short `x` read as zero.
///
/// # Panics
/// If `b` is not in `1..=32` or `out_len` is zero.
pub fn base_2b(x: &[u8], b: usize, out_len: usize) -> Vec<u32> {
    assert!((1..=32).contains(&b));
    assert!(out_len > 0);

    let mut baseb = vec![0; out_len];
    let mut j = 0;
    let mut bits = 0;
    let mut total: u64 = 0;

    for out in baseb.iter_mut() {
        for _ in 0..b.saturating_sub(bits).div_ceil(8) {
            total = (total << 8) + u64::from(x.get(j).copied().unwrap_or(0));
            j += 1;
            bits += 8;
        }
        bits -= b;
        *out = (total >> bits) as u32;
        total &= (1 << bits) - 1;
    }
    baseb
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_2b_reference_cases() {
        // A subset of tests/unit/test_base2b.py in shrincs-bip.
        let cases: &[(&str, usize, usize, &[u32])] = &[
            ("ff", 3, 2, &[7, 7]),
            ("f8", 3, 2, &[7, 6]),
            ("01", 1, 3, &[0, 0, 0]),
            ("", 4, 4, &[0, 0, 0, 0]),
            ("80", 4, 4, &[8, 0, 0, 0]),
            ("01", 32, 1, &[0x01000000]),
            ("ab", 16, 2, &[0xab00, 0]),
            ("8040", 4, 5, &[8, 0, 4, 0, 0]),
            ("b53ecd71a846e29f", 32, 2, &[0xb53ecd71, 0xa846e29f]),
            ("b53ecd71a846e29f", 24, 3, &[0xb53ecd, 0x71a846, 0xe29f00]),
            ("deadbeef", 13, 5, &[0x1bd5, 0x16fb, 0x1780, 0, 0]),
            (
                "ffffffffffffffff",
                23,
                4,
                &[0x7fffff, 0x7fffff, 0x7fffe0, 0],
            ),
            (
                "b53ecd71a846e29f5c",
                18,
                4,
                &[0x2d4fb, 0xd71a, 0x211b8, 0x29f5c],
            ),
            ("b53ecd71a846e29f5c0d", 17, 3, &[0x16a7d, 0x135c6, 0x14237]),
        ];
        for &(x, b, out_len, expected) in cases {
            assert_eq!(
                base_2b(&hex::decode(x).unwrap(), b, out_len),
                expected,
                "{x} b={b}"
            );
        }
    }

    #[test]
    fn integer_conversions() {
        assert_eq!(to_bytes(0x0102, 3), [0, 1, 2]);
        assert_eq!(to_bytes(u64::MAX, 8), [0xff; 8]);
        assert_eq!(to_bytes(0, 0), [0u8; 0]);
        assert_eq!(from_bytes(&[1, 2, 3]), 0x010203);
        assert_eq!(from_bytes(&[]), 0);
    }

    #[test]
    #[should_panic]
    fn to_bytes_rejects_overflow() {
        to_bytes(256, 1);
    }
}
