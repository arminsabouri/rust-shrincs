//! Flexible XMSS (FXMSS): the stateful tree of WOTS+C keys, either balanced or
//! unbalanced (a left spine whose right children are leaves). Heights count
//! down from `FXMSS_HEIGHT` at the root.

use crate::Error;
use crate::address::Adrs;
use crate::hash::h;
use crate::params::*;
use crate::wots::*;

/// `x >> n`, zero once `n` reaches the width of `x`.
fn shr(x: u64, n: u32) -> u64 {
    x.checked_shr(n).unwrap_or(0)
}

fn assert_valid_position(node_index: u64, node_height: u8, tree_shape: u8, tree_depth: u8) {
    assert!(tree_shape == FXMSS_SHAPE_UNBALANCED || tree_shape == FXMSS_SHAPE_BALANCED);
    assert!(FXMSS_HEIGHT - node_height <= tree_depth);
    assert_eq!(shr(node_index, u32::from(FXMSS_HEIGHT - node_height)), 0);
    // Balanced leaf indexes must fit in the 64-bit address field.
    assert!(tree_shape != FXMSS_SHAPE_BALANCED || tree_depth <= FXMSS_INDEX_BITS);
    // Unbalanced nodes lie on the left spine or are its right children.
    assert!(tree_shape == FXMSS_SHAPE_BALANCED || node_index <= 1);
}

/// Recursively computes the FXMSS node at `node_index` and `node_height`.
///
/// # Panics
/// If the position does not exist in a tree of this shape and depth.
pub fn fxmss_node(
    sk_seed: &[u8; 16],
    node_index: u64,
    node_height: u8,
    pk_seed: &[u8; 16],
    tree_shape: u8,
    tree_depth: u8,
) -> [u8; 16] {
    assert_valid_position(node_index, node_height, tree_shape, tree_depth);
    let node_depth = FXMSS_HEIGHT - node_height;

    if node_depth == tree_depth || (tree_shape == FXMSS_SHAPE_UNBALANCED && node_index == 1) {
        return wots_c_pubkey_gen(
            sk_seed,
            pk_seed,
            node_height,
            node_index,
            tree_shape,
            tree_depth,
        );
    }
    let child = |index| {
        fxmss_node(
            sk_seed,
            index,
            node_height - 1,
            pk_seed,
            tree_shape,
            tree_depth,
        )
    };
    let (lchild, rchild) = (child(node_index << 1), child((node_index << 1) + 1));
    h(
        pk_seed,
        &Adrs::fxmss_tree(node_height, node_index),
        &lchild,
        &rchild,
    )
}

/// Returns a `2 + 16 * (WOTS_C_CHAIN_COUNT + FXMSS_HEIGHT - leaf_height)`-byte
/// signature: the WOTS+C signature, then the authentication path.
///
/// # Panics
/// If the position is not a leaf of a tree of this shape and depth.
pub fn fxmss_sign(
    message_digest: &[u8; 32],
    sk_seed: &[u8; 16],
    leaf_index: u64,
    leaf_height: u8,
    pk_seed: &[u8; 16],
    tree_shape: u8,
    tree_depth: u8,
) -> Result<Vec<u8>, Error> {
    assert!(leaf_height < FXMSS_HEIGHT);
    assert_valid_position(leaf_index, leaf_height, tree_shape, tree_depth);
    let leaf_depth = FXMSS_HEIGHT - leaf_height;
    // Leaves are at the bottom layer or right children on the unbalanced spine.
    assert!(leaf_depth == tree_depth || (tree_shape == FXMSS_SHAPE_UNBALANCED && leaf_index == 1));

    let mut sig = wots_c_sign(
        message_digest,
        sk_seed,
        pk_seed,
        leaf_height,
        leaf_index,
        tree_shape,
        tree_depth,
    )?;
    for level in 0..leaf_depth {
        let sibling_index = shr(leaf_index, level.into()) ^ 1;
        sig.extend(fxmss_node(
            sk_seed,
            sibling_index,
            leaf_height + level,
            pk_seed,
            tree_shape,
            tree_depth,
        ));
    }
    Ok(sig)
}

/// Recovers the FXMSS root from a signature at the leaf `leaf_index` and
/// `leaf_height`, or `None` if the WOTS+C counter is invalid.
///
/// # Panics
/// If `signature` is not `2 + WOTS_C_CHAINS_SIZE + 16 * (FXMSS_HEIGHT - leaf_height)` bytes.
pub fn fxmss_pubkey_from_sig(
    leaf_index: u64,
    leaf_height: u8,
    signature: &[u8],
    message_digest: &[u8; 32],
    pk_seed: &[u8; 16],
) -> Option<[u8; 16]> {
    let leaf_depth = FXMSS_HEIGHT - leaf_height;
    assert_eq!(
        signature.len(),
        2 + WOTS_C_CHAINS_SIZE + 16 * usize::from(leaf_depth)
    );
    let (wots_sig, auth) = signature.split_at(2 + WOTS_C_CHAINS_SIZE);

    let mut node =
        wots_c_pubkey_from_sig(wots_sig, message_digest, pk_seed, leaf_height, leaf_index)?;
    for (level, sibling) in (0..leaf_depth).zip(auth.chunks_exact(16)) {
        let ancestor_index = shr(leaf_index, level.into());
        let parent = Adrs::fxmss_tree(leaf_height + level + 1, ancestor_index >> 1);
        let sibling = sibling.try_into().unwrap();
        node = if ancestor_index & 1 == 0 {
            h(pk_seed, &parent, &node, sibling)
        } else {
            h(pk_seed, &parent, sibling, &node)
        };
    }
    Some(node)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::sha256;
    use crate::reference::{self, *};

    const B: u8 = FXMSS_SHAPE_BALANCED;
    const U: u8 = FXMSS_SHAPE_UNBALANCED;

    #[test]
    fn fxmss_node_matches_reference() {
        assert_eq!(
            fxmss_node(&SK_SEED, 1, 253, &PK_SEED, B, 5).to_vec(),
            reference::get("fxmss_node_balanced")
        );
        assert_eq!(
            fxmss_node(&SK_SEED, 0, 252, &PK_SEED, U, 6).to_vec(),
            reference::get("fxmss_node_unbalanced")
        );
    }

    #[test]
    fn fxmss_sign_matches_reference() {
        let digest = sha256(b"digest");
        let cases = [
            ("fxmss_sign_balanced", 2, 250, B, 5),
            ("fxmss_sign_unbalanced", 1, 253, U, 6),
        ];
        for (name, leaf_index, leaf_height, shape, depth) in cases {
            let sig = fxmss_sign(
                &digest,
                &SK_SEED,
                leaf_index,
                leaf_height,
                &PK_SEED,
                shape,
                depth,
            )
            .unwrap();
            assert_eq!(sig, reference::get(name), "{name}");
            let root = fxmss_node(&SK_SEED, 0, FXMSS_HEIGHT, &PK_SEED, shape, depth);
            assert_eq!(
                fxmss_pubkey_from_sig(leaf_index, leaf_height, &sig, &digest, &PK_SEED),
                Some(root)
            );
        }
    }

    #[test]
    fn deep_unbalanced_leaf_roundtrip() {
        // Auth path levels past 64 shift the leaf index out entirely.
        let digest = sha256(b"digest");
        let sig = fxmss_sign(&digest, &SK_SEED, 1, 0, &PK_SEED, U, 255).unwrap();
        let root = fxmss_node(&SK_SEED, 0, FXMSS_HEIGHT, &PK_SEED, U, 255);
        assert_eq!(
            fxmss_pubkey_from_sig(1, 0, &sig, &digest, &PK_SEED),
            Some(root)
        );
    }
}
