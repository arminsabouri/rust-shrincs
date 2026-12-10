//! Known-answer values from `tests/vectors/reference.txt`.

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
