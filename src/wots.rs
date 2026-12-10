//! Winternitz one-time signatures: WOTS-TW on the stateless path, WOTS+C on the
//! stateful path.

use crate::Error;
use crate::address::Adrs;
use crate::hash::*;
use crate::params::*;
use crate::utils::base_2b;

const WOTS_TW_CHAIN_MAX: u32 = (1 << WOTS_TW_CHAIN_BITS) - 1;
const WOTS_C_CHAIN_MAX: u32 = (1 << WOTS_C_CHAIN_BITS) - 1;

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

/// Iterates a WOTS+C hash chain from index `start` to `stop`.
///
/// # Panics
/// Unless `start <= stop < 2**WOTS_C_CHAIN_BITS`.
pub fn wots_c_chain_iter(
    mut node: [u8; 16],
    start: u32,
    stop: u32,
    pk_seed: &[u8; 16],
    node_height: u8,
    node_index: u64,
    chain_index: u32,
) -> [u8; 16] {
    assert!(start <= stop && stop <= WOTS_C_CHAIN_MAX);
    for j in start..stop {
        node = f(
            pk_seed,
            &Adrs::wots_c_hash(node_height, node_index, chain_index, j),
            &node,
        );
    }
    node
}

/// The chain indexes `counter` maps `message_digest` to, or `None` unless they
/// sum to `WOTS_C_CONSTANT_SUM`.
pub fn wots_c_map_digest(
    pk_seed: &[u8; 16],
    message_digest: &[u8; 32],
    node_height: u8,
    node_index: u64,
    counter: u16,
) -> Option<Vec<u32>> {
    let hashed = h_grind(
        pk_seed,
        &Adrs::wots_c_grind(node_height, node_index),
        message_digest,
        counter,
    );
    let indexes = base_2b(&hashed, WOTS_C_CHAIN_BITS, WOTS_C_CHAIN_COUNT);
    (indexes.iter().sum::<u32>() == WOTS_C_CONSTANT_SUM as u32).then_some(indexes)
}

/// The lowest counter that maps `message_digest` to a constant-sum index set,
/// and that index set.
pub fn wots_c_grind_to_constant_sum(
    pk_seed: &[u8; 16],
    message_digest: &[u8; 32],
    node_height: u8,
    node_index: u64,
) -> Result<(u16, Vec<u32>), Error> {
    (0..=u16::MAX)
        .find_map(|i| {
            Some((
                i,
                wots_c_map_digest(pk_seed, message_digest, node_height, node_index, i)?,
            ))
        })
        .ok_or(Error::WotsCGrindExhausted)
}

fn wots_c_sk(
    sk_seed: &[u8; 16],
    pk_seed: &[u8; 16],
    node_height: u8,
    node_index: u64,
    tree_shape: u8,
    tree_depth: u8,
    chain_index: u32,
) -> [u8; 16] {
    let adrs = Adrs::wots_c_prf(node_height, node_index, tree_shape, tree_depth, chain_index);
    prf(pk_seed, sk_seed, &adrs)
}

pub fn wots_c_pubkey_gen(
    sk_seed: &[u8; 16],
    pk_seed: &[u8; 16],
    node_height: u8,
    node_index: u64,
    tree_shape: u8,
    tree_depth: u8,
) -> [u8; 16] {
    let tips: Vec<u8> = (0..WOTS_C_CHAIN_COUNT as u32)
        .flat_map(|i| {
            let sk = wots_c_sk(
                sk_seed,
                pk_seed,
                node_height,
                node_index,
                tree_shape,
                tree_depth,
                i,
            );
            wots_c_chain_iter(sk, 0, WOTS_C_CHAIN_MAX, pk_seed, node_height, node_index, i)
        })
        .collect();
    t_sf(pk_seed, &Adrs::wots_c_pk(node_height, node_index), &tips)
}

/// Returns a `2 + WOTS_C_CHAINS_SIZE`-byte signature: the grinding counter,
/// then the chain values.
pub fn wots_c_sign(
    message_digest: &[u8; 32],
    sk_seed: &[u8; 16],
    pk_seed: &[u8; 16],
    node_height: u8,
    node_index: u64,
    tree_shape: u8,
    tree_depth: u8,
) -> Result<Vec<u8>, Error> {
    let (counter, indexes) =
        wots_c_grind_to_constant_sum(pk_seed, message_digest, node_height, node_index)?;
    let mut signature = counter.to_be_bytes().to_vec();
    for (index, i) in indexes.into_iter().zip(0..) {
        let sk = wots_c_sk(
            sk_seed,
            pk_seed,
            node_height,
            node_index,
            tree_shape,
            tree_depth,
            i,
        );
        signature.extend(wots_c_chain_iter(
            sk,
            0,
            index,
            pk_seed,
            node_height,
            node_index,
            i,
        ));
    }
    Ok(signature)
}

/// The WOTS+C public key `signature` recovers, or `None` if its counter does
/// not yield a constant-sum index set.
///
/// # Panics
/// If `signature` is not `2 + WOTS_C_CHAINS_SIZE` bytes.
pub fn wots_c_pubkey_from_sig(
    signature: &[u8],
    message_digest: &[u8; 32],
    pk_seed: &[u8; 16],
    node_height: u8,
    node_index: u64,
) -> Option<[u8; 16]> {
    assert_eq!(signature.len(), 2 + WOTS_C_CHAINS_SIZE);
    let counter = u16::from_be_bytes([signature[0], signature[1]]);
    let indexes = wots_c_map_digest(pk_seed, message_digest, node_height, node_index, counter)?;
    let tips: Vec<u8> = indexes
        .into_iter()
        .zip(signature[2..].chunks_exact(16))
        .zip(0..)
        .flat_map(|((index, sig), i)| {
            let node = sig.try_into().unwrap();
            wots_c_chain_iter(
                node,
                index,
                WOTS_C_CHAIN_MAX,
                pk_seed,
                node_height,
                node_index,
                i,
            )
        })
        .collect();
    Some(t_sf(
        pk_seed,
        &Adrs::wots_c_pk(node_height, node_index),
        &tips,
    ))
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

    #[test]
    fn wots_c_matches_reference() {
        let digest = sha256(b"digest");
        assert_eq!(
            wots_c_chain_iter(NODE, 2, 15, &PK_SEED, 250, 1, 4).to_vec(),
            reference::get("wots_c_chain_iter")
        );
        let (counter, indexes) = wots_c_grind_to_constant_sum(&PK_SEED, &digest, 250, 1).unwrap();
        assert_eq!(
            u64::from(counter).to_be_bytes().to_vec(),
            reference::get("wots_c_grind_counter")
        );
        let indexes: Vec<u8> = indexes.iter().map(|&i| i as u8).collect();
        assert_eq!(indexes, reference::get("wots_c_grind_indexes"));
        let pk = wots_c_pubkey_gen(&SK_SEED, &PK_SEED, 250, 1, 0, 5);
        assert_eq!(pk.to_vec(), reference::get("wots_c_pubkey_gen"));
        let sig = wots_c_sign(&digest, &SK_SEED, &PK_SEED, 250, 1, 0, 5).unwrap();
        assert_eq!(sig, reference::get("wots_c_sign"));
        assert_eq!(
            wots_c_pubkey_from_sig(&sig, &digest, &PK_SEED, 250, 1),
            Some(pk)
        );
        let mut bad_counter = sig.clone();
        bad_counter[1] ^= 1;
        assert_ne!(
            wots_c_pubkey_from_sig(&bad_counter, &digest, &PK_SEED, 250, 1),
            Some(pk)
        );
    }
}
