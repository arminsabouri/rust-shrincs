//! Known-answer values from `tests/vectors/reference.txt`, and the inputs
//! `tools/dump_reference.py` computed them from.

pub const PK_SEED: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
pub const SK_SEED: [u8; 16] = [
    16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
];
pub const SK_PRF: [u8; 16] = [
    32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47,
];
pub const NODE: [u8; 16] = [
    48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63,
];
pub const MSG16: [u8; 16] = [
    64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79,
];
pub const M: &[u8] = b"message";

/// The value dumped under `name`.
///
/// # Panics
/// If `name` is not in the file.
pub fn get(name: &str) -> Vec<u8> {
    include_str!("../tests/vectors/reference.txt")
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
        .map(|value| hex::decode(value).unwrap())
        .unwrap_or_else(|| panic!("no reference value {name}"))
}
