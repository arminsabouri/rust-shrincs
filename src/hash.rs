//! SHA-256 based tweakable hash functions, PRFs and message digests.

use sha2::{Digest, Sha256};

use crate::address::Adrs;
use crate::params::*;

pub fn sha256(message: &[u8]) -> [u8; 32] {
    Sha256::digest(message).into()
}

/// HMAC-SHA256 for keys of at most 64 bytes.
///
/// # Panics
/// If `key` is longer than 64 bytes.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    assert!(key.len() <= 64);
    let mut padded_key = [0u8; 64];
    padded_key[..key.len()].copy_from_slice(key);
    let inner = Sha256::new()
        .chain_update(padded_key.map(|b| b ^ 0x36))
        .chain_update(message)
        .finalize();
    Sha256::new()
        .chain_update(padded_key.map(|b| b ^ 0x5c))
        .chain_update(inner)
        .finalize()
        .into()
}

/// `sha256(pk_seed || zeros(48) || adrs || m)[:16]`, the shape shared by every
/// tweakable hash and `PRF`.
fn tweak(pk_seed: &[u8; 16], adrs: &[u8], m: &[u8]) -> [u8; 16] {
    let digest = Sha256::new()
        .chain_update(pk_seed)
        .chain_update([0u8; 48])
        .chain_update(adrs)
        .chain_update(m)
        .finalize();
    digest[..16].try_into().unwrap()
}

/// # Panics
/// If `m_l` is not `WOTS_TW_CHAINS_SIZE` bytes.
pub fn t_sl(pk_seed: &[u8; 16], adrs: &Adrs, m_l: &[u8]) -> [u8; 16] {
    assert_eq!(m_l.len(), WOTS_TW_CHAINS_SIZE);
    tweak(pk_seed, &adrs.0, m_l)
}

/// # Panics
/// If `m_l` is not `WOTS_C_CHAINS_SIZE` bytes.
pub fn t_sf(pk_seed: &[u8; 16], adrs: &Adrs, m_l: &[u8]) -> [u8; 16] {
    assert_eq!(m_l.len(), WOTS_C_CHAINS_SIZE);
    tweak(pk_seed, &adrs.0, m_l)
}

/// # Panics
/// If `m_k` is not `SPHX_FORS_COUNT * 16` bytes.
pub fn t_k(pk_seed: &[u8; 16], adrs: &Adrs, m_k: &[u8]) -> [u8; 16] {
    assert_eq!(m_k.len(), SPHX_FORS_COUNT * 16);
    tweak(pk_seed, &adrs.0, m_k)
}

pub fn f(pk_seed: &[u8; 16], adrs: &Adrs, m_1: &[u8; 16]) -> [u8; 16] {
    tweak(pk_seed, &adrs.0, m_1)
}

/// `H` on `m_2 = left || right`, the two children of a Merkle node.
pub fn h(pk_seed: &[u8; 16], adrs: &Adrs, left: &[u8; 16], right: &[u8; 16]) -> [u8; 16] {
    let mut m_2 = [0; 32];
    m_2[..16].copy_from_slice(left);
    m_2[16..].copy_from_slice(right);
    tweak(pk_seed, &adrs.0, &m_2)
}

/// Hashes only the leading 10 bytes of `adrs`.
pub fn h_grind(pk_seed: &[u8; 16], adrs: &Adrs, digest: &[u8; 32], counter: u16) -> [u8; 16] {
    let mut m = [0u8; 42];
    m[..32].copy_from_slice(digest);
    m[40..].copy_from_slice(&counter.to_be_bytes());
    tweak(pk_seed, &adrs.0[..10], &m)
}

pub fn prf(pk_seed: &[u8; 16], sk_seed: &[u8; 16], adrs: &Adrs) -> [u8; 16] {
    tweak(pk_seed, &adrs.0, sk_seed)
}

pub fn h_msg_sl(r: &[u8; 16], pk_seed: &[u8; 16], sl_root: &[u8; 16], m: &[u8]) -> [u8; 32] {
    let inner = Sha256::new()
        .chain_update(r)
        .chain_update(pk_seed)
        .chain_update(sl_root)
        .chain_update(m)
        .finalize();
    Sha256::new()
        .chain_update(r)
        .chain_update(pk_seed)
        .chain_update(inner)
        .chain_update([0u8; 4])
        .finalize()
        .into()
}

fn leaf_bytes(leaf_height: u8, leaf_index: u64) -> [u8; 9] {
    let mut leaf = [0; 9];
    leaf[0] = leaf_height;
    leaf[1..].copy_from_slice(&leaf_index.to_be_bytes());
    leaf
}

pub fn h_msg_sf(
    r: &[u8; 16],
    pk_seed: &[u8; 16],
    sf_root: &[u8; 16],
    leaf_height: u8,
    leaf_index: u64,
    m: &[u8],
) -> [u8; 32] {
    let leaf = leaf_bytes(leaf_height, leaf_index);
    let inner = Sha256::new()
        .chain_update(r)
        .chain_update(pk_seed)
        .chain_update(sf_root)
        .chain_update(leaf)
        .chain_update(m)
        .finalize();
    Sha256::new()
        .chain_update(r)
        .chain_update(pk_seed)
        .chain_update(inner)
        .chain_update(leaf)
        .finalize()
        .into()
}

pub fn prf_msg_sl(sk_prf: &[u8; 16], opt_rand: &[u8; 16], m: &[u8]) -> [u8; 16] {
    let message = [opt_rand.as_slice(), m].concat();
    hmac_sha256(sk_prf, &message)[..16].try_into().unwrap()
}

pub fn prf_msg_sf(
    sk_prf: &[u8; 16],
    pk_seed: &[u8; 16],
    leaf_height: u8,
    leaf_index: u64,
    m: &[u8],
) -> [u8; 16] {
    let mut key = [0xff; 64];
    key[..16].copy_from_slice(sk_prf);
    let message = [pk_seed.as_slice(), &leaf_bytes(leaf_height, leaf_index), m].concat();
    hmac_sha256(&key, &message)[..16].try_into().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reference::{self, *};

    fn ramp(len: usize) -> Vec<u8> {
        (0..len).map(|i| i as u8).collect()
    }

    #[test]
    fn hashes_match_reference() {
        let digest = sha256(b"digest");
        let cases: [(&str, Vec<u8>); 12] = [
            ("hmac_sha256", hmac_sha256(&SK_PRF, M).to_vec()),
            (
                "t_sl",
                t_sl(
                    &PK_SEED,
                    &Adrs::wots_tw_pk(1, 2, 3),
                    &ramp(WOTS_TW_CHAINS_SIZE),
                )
                .to_vec(),
            ),
            (
                "t_sf",
                t_sf(
                    &PK_SEED,
                    &Adrs::wots_c_pk(250, 2),
                    &ramp(WOTS_C_CHAINS_SIZE),
                )
                .to_vec(),
            ),
            (
                "t_k",
                t_k(
                    &PK_SEED,
                    &Adrs::fors_roots(1, 2, 3),
                    &ramp(SPHX_FORS_COUNT * 16),
                )
                .to_vec(),
            ),
            (
                "f",
                f(&PK_SEED, &Adrs::wots_tw_hash(1, 2, 3, 4, 5), &NODE).to_vec(),
            ),
            (
                "h",
                h(&PK_SEED, &Adrs::xmss_tree(1, 2, 3, 4), &NODE, &MSG16).to_vec(),
            ),
            (
                "h_grind",
                h_grind(&PK_SEED, &Adrs::wots_c_grind(250, 2), &digest, 0x1234).to_vec(),
            ),
            (
                "prf",
                prf(&PK_SEED, &SK_SEED, &Adrs::wots_tw_prf(1, 2, 3, 4)).to_vec(),
            ),
            ("h_msg_sl", h_msg_sl(&NODE, &PK_SEED, &MSG16, M).to_vec()),
            (
                "h_msg_sf",
                h_msg_sf(&NODE, &PK_SEED, &MSG16, 250, 3, M).to_vec(),
            ),
            ("prf_msg_sl", prf_msg_sl(&SK_PRF, &NODE, M).to_vec()),
            (
                "prf_msg_sf",
                prf_msg_sf(&SK_PRF, &PK_SEED, 250, 3, M).to_vec(),
            ),
        ];
        for (name, value) in cases {
            assert_eq!(value, reference::get(name), "{name}");
        }
    }
}
