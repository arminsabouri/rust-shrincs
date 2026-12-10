//! XMSS trees of WOTS-TW keys, and the hypertree of XMSS trees on the
//! stateless path.

use crate::address::Adrs;
use crate::hash::h;
use crate::params::*;
use crate::wots::*;

/// Recursively computes the XMSS node at `node_index` and `node_height`.
///
/// # Panics
/// Unless `node_height <= SPHX_XMSS_HEIGHT` and the index fits that height.
pub fn xmss_node(
    sk_seed: &[u8; 16],
    node_index: u32,
    node_height: u32,
    pk_seed: &[u8; 16],
    layer: u8,
    tree_address: u64,
) -> [u8; 16] {
    assert!(node_height as usize <= SPHX_XMSS_HEIGHT);
    assert!(node_index < 1 << (SPHX_XMSS_HEIGHT as u32 - node_height));

    if node_height == 0 {
        return wots_tw_pubkey_gen(sk_seed, pk_seed, layer, tree_address, node_index);
    }
    let lchild = xmss_node(
        sk_seed,
        node_index << 1,
        node_height - 1,
        pk_seed,
        layer,
        tree_address,
    );
    let rchild = xmss_node(
        sk_seed,
        (node_index << 1) + 1,
        node_height - 1,
        pk_seed,
        layer,
        tree_address,
    );
    let parent = Adrs::xmss_tree(layer, tree_address, node_height, node_index);
    h(pk_seed, &parent, &lchild, &rchild)
}

/// Returns a `SPHX_XMSS_SIGNATURE_SIZE`-byte signature: the WOTS-TW signature,
/// then the authentication path.
///
/// # Panics
/// Unless `keypair_index < 2**SPHX_XMSS_HEIGHT`.
pub fn xmss_sign(
    message: &[u8; 16],
    sk_seed: &[u8; 16],
    keypair_index: u32,
    pk_seed: &[u8; 16],
    layer: u8,
    tree_address: u64,
) -> Vec<u8> {
    assert!(keypair_index < 1 << SPHX_XMSS_HEIGHT);
    let mut sig = wots_tw_sign(
        message,
        sk_seed,
        pk_seed,
        layer,
        tree_address,
        keypair_index,
    );
    for j in 0..SPHX_XMSS_HEIGHT as u32 {
        let sibling_index = (keypair_index >> j) ^ 1;
        sig.extend(xmss_node(
            sk_seed,
            sibling_index,
            j,
            pk_seed,
            layer,
            tree_address,
        ));
    }
    sig
}

/// Recovers the XMSS root from a signature at leaf `keypair_index`.
///
/// # Panics
/// Unless `keypair_index < 2**SPHX_XMSS_HEIGHT` and `signature` is
/// `SPHX_XMSS_SIGNATURE_SIZE` bytes.
pub fn xmss_pubkey_from_sig(
    keypair_index: u32,
    signature: &[u8],
    message: &[u8; 16],
    pk_seed: &[u8; 16],
    layer: u8,
    tree_address: u64,
) -> [u8; 16] {
    assert!(keypair_index < 1 << SPHX_XMSS_HEIGHT);
    assert_eq!(signature.len(), SPHX_XMSS_SIGNATURE_SIZE);
    let (wots_sig, xmss_auth) = signature.split_at(WOTS_TW_CHAINS_SIZE);

    let mut node = wots_tw_pubkey_from_sig(
        wots_sig,
        message,
        pk_seed,
        layer,
        tree_address,
        keypair_index,
    );
    for (k, sibling) in (0..).zip(xmss_auth.chunks_exact(16)) {
        let parent = Adrs::xmss_tree(layer, tree_address, k + 1, keypair_index >> (k + 1));
        let sibling = sibling.try_into().unwrap();
        node = if (keypair_index >> k) & 1 == 1 {
            h(pk_seed, &parent, sibling, &node)
        } else {
            h(pk_seed, &parent, &node, sibling)
        };
    }
    node
}

/// Returns a `HYPERTREE_SIGNATURE_SIZE`-byte signature.
///
/// # Panics
/// Unless `tree_index < 2**SPHX_TREE_INDEX_BITS` and
/// `leaf_index < 2**SPHX_XMSS_HEIGHT`.
pub fn hypertree_sign(
    message: &[u8; 16],
    sk_seed: &[u8; 16],
    pk_seed: &[u8; 16],
    mut tree_index: u64,
    mut leaf_index: u32,
) -> Vec<u8> {
    assert!(tree_index < 1 << SPHX_TREE_INDEX_BITS);
    assert!(leaf_index < 1 << SPHX_XMSS_HEIGHT);
    let mut message = *message;
    let mut sig = Vec::with_capacity(HYPERTREE_SIGNATURE_SIZE);
    for j in 0..SPHX_LAYER_COUNT as u8 {
        let layer_sig = xmss_sign(&message, sk_seed, leaf_index, pk_seed, j, tree_index);
        message = xmss_pubkey_from_sig(leaf_index, &layer_sig, &message, pk_seed, j, tree_index);
        leaf_index = (tree_index % (1 << SPHX_XMSS_HEIGHT)) as u32;
        tree_index >>= SPHX_XMSS_HEIGHT;
        sig.extend(layer_sig);
    }
    sig
}

/// # Panics
/// Unless `tree_index < 2**SPHX_TREE_INDEX_BITS`,
/// `leaf_index < 2**SPHX_XMSS_HEIGHT` and `signature` is
/// `HYPERTREE_SIGNATURE_SIZE` bytes.
pub fn hypertree_verify(
    message: &[u8; 16],
    signature: &[u8],
    pk_seed: &[u8; 16],
    mut tree_index: u64,
    mut leaf_index: u32,
    sl_root: &[u8; 16],
) -> bool {
    assert!(tree_index < 1 << SPHX_TREE_INDEX_BITS);
    assert!(leaf_index < 1 << SPHX_XMSS_HEIGHT);
    assert_eq!(signature.len(), HYPERTREE_SIGNATURE_SIZE);
    let mut message = *message;
    for (j, layer_sig) in (0..).zip(signature.chunks_exact(SPHX_XMSS_SIGNATURE_SIZE)) {
        message = xmss_pubkey_from_sig(leaf_index, layer_sig, &message, pk_seed, j, tree_index);
        leaf_index = (tree_index % (1 << SPHX_XMSS_HEIGHT)) as u32;
        tree_index >>= SPHX_XMSS_HEIGHT;
    }
    message == *sl_root
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reference::{self, *};

    #[test]
    fn xmss_matches_reference() {
        assert_eq!(
            xmss_node(&SK_SEED, 1, 3, &PK_SEED, 1, 2).to_vec(),
            reference::get("xmss_node")
        );
        let sig = xmss_sign(&MSG16, &SK_SEED, 5, &PK_SEED, 1, 2);
        assert_eq!(sig, reference::get("xmss_sign"));
        let root = xmss_node(&SK_SEED, 0, SPHX_XMSS_HEIGHT as u32, &PK_SEED, 1, 2);
        assert_eq!(xmss_pubkey_from_sig(5, &sig, &MSG16, &PK_SEED, 1, 2), root);
    }

    #[test]
    fn hypertree_roundtrip() {
        let sl_root = xmss_node(
            &SK_SEED,
            0,
            SPHX_XMSS_HEIGHT as u32,
            &PK_SEED,
            SPHX_LAYER_COUNT as u8 - 1,
            0,
        );
        let (tree_index, leaf_index) = (0x0c2e8483c, 0x170);
        let sig = hypertree_sign(&MSG16, &SK_SEED, &PK_SEED, tree_index, leaf_index);
        assert!(hypertree_verify(
            &MSG16, &sig, &PK_SEED, tree_index, leaf_index, &sl_root
        ));
        assert!(!hypertree_verify(
            &NODE, &sig, &PK_SEED, tree_index, leaf_index, &sl_root
        ));
    }
}
