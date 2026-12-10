//! FORS few-time signatures on the stateless path. Node indexes span the whole
//! forest: node `l` of tree `t` at height `h` is `t * 2**(SPHX_FORS_HEIGHT - h) + l`.

use crate::address::Adrs;
use crate::hash::*;
use crate::params::*;
use crate::utils::base_2b;

pub fn fors_sk_gen(
    sk_seed: &[u8; 16],
    pk_seed: &[u8; 16],
    layer: u8,
    tree_address: u64,
    keypair_index: u32,
    node_index: u32,
) -> [u8; 16] {
    prf(
        pk_seed,
        sk_seed,
        &Adrs::fors_prf(layer, tree_address, keypair_index, node_index),
    )
}

/// Recursively computes the FORS node at forest-wide `node_index` and `node_height`.
///
/// # Panics
/// Unless `node_height <= SPHX_FORS_HEIGHT` and the index fits that height.
pub fn fors_node(
    sk_seed: &[u8; 16],
    node_index: u32,
    node_height: u32,
    pk_seed: &[u8; 16],
    layer: u8,
    tree_address: u64,
    keypair_index: u32,
) -> [u8; 16] {
    assert!(node_height as usize <= SPHX_FORS_HEIGHT);
    assert!((node_index as usize) < SPHX_FORS_COUNT << (SPHX_FORS_HEIGHT - node_height as usize));

    if node_height == 0 {
        let preimage = fors_sk_gen(
            sk_seed,
            pk_seed,
            layer,
            tree_address,
            keypair_index,
            node_index,
        );
        let leaf = Adrs::fors_tree(layer, tree_address, keypair_index, 0, node_index);
        return f(pk_seed, &leaf, &preimage);
    }
    let child = |index| {
        fors_node(
            sk_seed,
            index,
            node_height - 1,
            pk_seed,
            layer,
            tree_address,
            keypair_index,
        )
    };
    let (lchild, rchild) = (child(node_index << 1), child((node_index << 1) + 1));
    let parent = Adrs::fors_tree(layer, tree_address, keypair_index, node_height, node_index);
    h(pk_seed, &parent, &lchild, &rchild)
}

fn fors_tree_indexes(message_digest: &[u8]) -> impl Iterator<Item = u32> {
    base_2b(message_digest, SPHX_FORS_HEIGHT, SPHX_FORS_COUNT)
        .into_iter()
        .zip(0..)
        .map(|(leaf, i)| (i << SPHX_FORS_HEIGHT) + leaf)
}

/// Returns a `FORS_SIGNATURE_SIZE`-byte signature: per tree, the leaf preimage
/// then its authentication path.
///
/// # Panics
/// If `message_digest` is not `FORS_DIGEST_SIZE` bytes.
pub fn fors_sign(
    message_digest: &[u8],
    sk_seed: &[u8; 16],
    pk_seed: &[u8; 16],
    layer: u8,
    tree_address: u64,
    keypair_index: u32,
) -> Vec<u8> {
    assert_eq!(message_digest.len(), FORS_DIGEST_SIZE);
    let mut sig = Vec::with_capacity(FORS_SIGNATURE_SIZE);
    for tree_index in fors_tree_indexes(message_digest) {
        sig.extend(fors_sk_gen(
            sk_seed,
            pk_seed,
            layer,
            tree_address,
            keypair_index,
            tree_index,
        ));
        for j in 0..SPHX_FORS_HEIGHT as u32 {
            let sibling_index = (tree_index >> j) ^ 1;
            sig.extend(fors_node(
                sk_seed,
                sibling_index,
                j,
                pk_seed,
                layer,
                tree_address,
                keypair_index,
            ));
        }
    }
    sig
}

/// Recovers the FORS public key from a signature.
///
/// # Panics
/// If `signature` is not `FORS_SIGNATURE_SIZE` bytes or `message_digest` is not
/// `FORS_DIGEST_SIZE` bytes.
pub fn fors_pubkey_from_sig(
    signature: &[u8],
    message_digest: &[u8],
    pk_seed: &[u8; 16],
    layer: u8,
    tree_address: u64,
    keypair_index: u32,
) -> [u8; 16] {
    assert_eq!(signature.len(), FORS_SIGNATURE_SIZE);
    assert_eq!(message_digest.len(), FORS_DIGEST_SIZE);
    let mut roots = Vec::with_capacity(SPHX_FORS_COUNT * 16);
    for (tree_index, tree_sig) in
        fors_tree_indexes(message_digest).zip(signature.chunks_exact(16 * (SPHX_FORS_HEIGHT + 1)))
    {
        let mut nodes = tree_sig
            .chunks_exact(16)
            .map(|n| <&[u8; 16]>::try_from(n).unwrap());
        let leaf = Adrs::fors_tree(layer, tree_address, keypair_index, 0, tree_index);
        let mut node = f(pk_seed, &leaf, nodes.next().unwrap());
        for (j, sibling) in (0..).zip(nodes) {
            let parent = Adrs::fors_tree(
                layer,
                tree_address,
                keypair_index,
                j + 1,
                tree_index >> (j + 1),
            );
            node = if (tree_index >> j) & 1 == 1 {
                h(pk_seed, &parent, sibling, &node)
            } else {
                h(pk_seed, &parent, &node, sibling)
            };
        }
        roots.extend(node);
    }
    t_k(
        pk_seed,
        &Adrs::fors_roots(layer, tree_address, keypair_index),
        &roots,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reference::{self, *};

    #[test]
    fn fors_matches_reference() {
        assert_eq!(
            fors_node(&SK_SEED, 3, 2, &PK_SEED, 0, 7, 9).to_vec(),
            reference::get("fors_node")
        );
        let digest = &sha256(b"digest")[..FORS_DIGEST_SIZE];
        let sig = fors_sign(digest, &SK_SEED, &PK_SEED, 0, 7, 9);
        assert_eq!(sig, reference::get("fors_sign"));

        let roots: Vec<u8> = (0..SPHX_FORS_COUNT as u32)
            .flat_map(|t| fors_node(&SK_SEED, t, SPHX_FORS_HEIGHT as u32, &PK_SEED, 0, 7, 9))
            .collect();
        let pk = t_k(&PK_SEED, &Adrs::fors_roots(0, 7, 9), &roots);
        assert_eq!(fors_pubkey_from_sig(&sig, digest, &PK_SEED, 0, 7, 9), pk);
    }
}
