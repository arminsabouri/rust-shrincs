//! Winternitz one-time signatures: WOTS-TW on the stateless path, WOTS+C on the
//! stateful path.

use crate::address::Adrs;
use crate::hash::*;
use crate::params::*;
use crate::utils::base_2b;

const WOTS_TW_CHAIN_MAX: u32 = (1 << WOTS_TW_CHAIN_BITS) - 1;

/// Iterates a WOTS-TW hash chain from index `start` to `stop`.
///
/// # Panics
/// Unless `start <= stop < 2**WOTS_TW_CHAIN_BITS`.
#[allow(clippy::too_many_arguments)]
pub fn wots_tw_chain_iter(
    mut node: [u8; 16],
    start: u32,
    stop: u32,
    pk_seed: &[u8; 16],
    layer: u8,
    tree_address: u64,
    keypair_index: u32,
    chain_index: u32,
) -> [u8; 16] {
    assert!(start <= stop && stop <= WOTS_TW_CHAIN_MAX);
    for j in start..stop {
        let adrs = Adrs::wots_tw_hash(layer, tree_address, keypair_index, chain_index, j);
        node = f(pk_seed, &adrs, &node);
    }
    node
}

/// Maps a message to `WOTS_TW_CHAIN_COUNT` chain indexes, checksum last.
pub fn wots_tw_message_to_indexes(message: &[u8; 16]) -> Vec<u32> {
    let mut indexes = base_2b(message, WOTS_TW_CHAIN_BITS, WOTS_TW_CHAIN_COUNT1);
    let checksum = WOTS_TW_CHECKSUM_MAX as u32 - indexes.iter().sum::<u32>();
    for i in (0..WOTS_TW_CHAIN_COUNT2).rev() {
        indexes.push((checksum >> (WOTS_TW_CHAIN_BITS * i)) & WOTS_TW_CHAIN_MAX);
    }
    indexes
}

pub fn wots_tw_pubkey_gen(
    sk_seed: &[u8; 16],
    pk_seed: &[u8; 16],
    layer: u8,
    tree_address: u64,
    keypair_index: u32,
) -> [u8; 16] {
    let tips: Vec<u8> = (0..WOTS_TW_CHAIN_COUNT as u32)
        .flat_map(|i| {
            let sk = prf(
                pk_seed,
                sk_seed,
                &Adrs::wots_tw_prf(layer, tree_address, keypair_index, i),
            );
            wots_tw_chain_iter(
                sk,
                0,
                WOTS_TW_CHAIN_MAX,
                pk_seed,
                layer,
                tree_address,
                keypair_index,
                i,
            )
        })
        .collect();
    t_sl(
        pk_seed,
        &Adrs::wots_tw_pk(layer, tree_address, keypair_index),
        &tips,
    )
}

/// Returns a `WOTS_TW_CHAINS_SIZE`-byte signature.
pub fn wots_tw_sign(
    message: &[u8; 16],
    sk_seed: &[u8; 16],
    pk_seed: &[u8; 16],
    layer: u8,
    tree_address: u64,
    keypair_index: u32,
) -> Vec<u8> {
    wots_tw_message_to_indexes(message)
        .into_iter()
        .zip(0..)
        .flat_map(|(index, i)| {
            let sk = prf(
                pk_seed,
                sk_seed,
                &Adrs::wots_tw_prf(layer, tree_address, keypair_index, i),
            );
            wots_tw_chain_iter(sk, 0, index, pk_seed, layer, tree_address, keypair_index, i)
        })
        .collect()
}

/// # Panics
/// If `signature` is not `WOTS_TW_CHAINS_SIZE` bytes.
pub fn wots_tw_pubkey_from_sig(
    signature: &[u8],
    message: &[u8; 16],
    pk_seed: &[u8; 16],
    layer: u8,
    tree_address: u64,
    keypair_index: u32,
) -> [u8; 16] {
    assert_eq!(signature.len(), WOTS_TW_CHAINS_SIZE);
    let tips: Vec<u8> = wots_tw_message_to_indexes(message)
        .into_iter()
        .zip(signature.chunks_exact(16))
        .zip(0..)
        .flat_map(|((index, sig), i)| {
            let node = sig.try_into().unwrap();
            wots_tw_chain_iter(
                node,
                index,
                WOTS_TW_CHAIN_MAX,
                pk_seed,
                layer,
                tree_address,
                keypair_index,
                i,
            )
        })
        .collect();
    t_sl(
        pk_seed,
        &Adrs::wots_tw_pk(layer, tree_address, keypair_index),
        &tips,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reference::{self, *};

    #[test]
    fn wots_tw_matches_reference() {
        let indexes: Vec<u8> = wots_tw_message_to_indexes(&MSG16)
            .iter()
            .map(|&i| i as u8)
            .collect();
        assert_eq!(indexes, reference::get("wots_tw_message_to_indexes"));
        assert_eq!(
            wots_tw_chain_iter(NODE, 3, 12, &PK_SEED, 2, 5, 7, 9).to_vec(),
            reference::get("wots_tw_chain_iter")
        );
        let pk = wots_tw_pubkey_gen(&SK_SEED, &PK_SEED, 1, 3, 5);
        assert_eq!(pk.to_vec(), reference::get("wots_tw_pubkey_gen"));
        let sig = wots_tw_sign(&MSG16, &SK_SEED, &PK_SEED, 1, 3, 5);
        assert_eq!(sig, reference::get("wots_tw_sign"));
        assert_eq!(wots_tw_pubkey_from_sig(&sig, &MSG16, &PK_SEED, 1, 3, 5), pk);
    }
}
