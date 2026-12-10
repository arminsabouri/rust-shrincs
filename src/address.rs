//! Typed addresses (ADRS) that tweak the hash functions.

use crate::params::*;

/// A serialized 22-byte address: the common height/index prefix, the address
/// type, and three payload words. On the stateless path height and index
/// identify a hypertree layer and XMSS tree, on the stateful path an FXMSS node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Adrs(pub [u8; 22]);

impl Adrs {
    fn pack(height: u8, index: u64, address_type: u8, word1: u32, word2: u32, word3: u32) -> Self {
        let mut a = [0; 22];
        a[0] = height;
        a[1..9].copy_from_slice(&index.to_be_bytes());
        a[9] = address_type;
        a[10..14].copy_from_slice(&word1.to_be_bytes());
        a[14..18].copy_from_slice(&word2.to_be_bytes());
        a[18..22].copy_from_slice(&word3.to_be_bytes());
        Adrs(a)
    }

    pub fn wots_tw_hash(
        layer: u8,
        tree: u64,
        keypair_index: u32,
        chain_index: u32,
        hash_index: u32,
    ) -> Self {
        Self::pack(
            layer,
            tree,
            SL_WOTS_TW_HASH,
            keypair_index,
            chain_index,
            hash_index,
        )
    }

    pub fn wots_tw_prf(layer: u8, tree: u64, keypair_index: u32, chain_index: u32) -> Self {
        Self::pack(layer, tree, SL_WOTS_TW_PRF, keypair_index, chain_index, 0)
    }

    pub fn wots_tw_pk(layer: u8, tree: u64, keypair_index: u32) -> Self {
        Self::pack(layer, tree, SL_WOTS_TW_PK, keypair_index, 0, 0)
    }

    pub fn xmss_tree(layer: u8, tree: u64, tree_height: u32, tree_index: u32) -> Self {
        Self::pack(layer, tree, SL_XMSS_TREE, 0, tree_height, tree_index)
    }

    pub fn fors_tree(
        layer: u8,
        tree: u64,
        keypair_index: u32,
        tree_height: u32,
        tree_index: u32,
    ) -> Self {
        Self::pack(
            layer,
            tree,
            SL_FORS_TREE,
            keypair_index,
            tree_height,
            tree_index,
        )
    }

    pub fn fors_roots(layer: u8, tree: u64, keypair_index: u32) -> Self {
        Self::pack(layer, tree, SL_FORS_ROOTS, keypair_index, 0, 0)
    }

    pub fn fors_prf(layer: u8, tree: u64, keypair_index: u32, tree_index: u32) -> Self {
        Self::pack(layer, tree, SL_FORS_PRF, keypair_index, 0, tree_index)
    }

    pub fn wots_c_hash(height: u8, index: u64, chain_index: u32, hash_index: u32) -> Self {
        Self::pack(height, index, SF_WOTS_C_HASH, 0, chain_index, hash_index)
    }

    pub fn wots_c_prf(
        height: u8,
        index: u64,
        tree_shape: u8,
        tree_depth: u8,
        chain_index: u32,
    ) -> Self {
        let word1 = (u32::from(tree_shape) << 24) + (u32::from(tree_depth) << 16);
        Self::pack(height, index, SF_WOTS_C_PRF, word1, chain_index, 0)
    }

    pub fn wots_c_pk(height: u8, index: u64) -> Self {
        Self::pack(height, index, SF_WOTS_C_PK, 0, 0, 0)
    }

    pub fn wots_c_grind(height: u8, index: u64) -> Self {
        Self::pack(height, index, SF_WOTS_C_GRIND, 0, 0, 0)
    }

    pub fn fxmss_tree(height: u8, index: u64) -> Self {
        Self::pack(height, index, SF_FXMSS_TREE, 0, 0, 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reference;

    #[test]
    fn serialization_matches_reference() {
        let cases = [
            ("adrs_wots_tw_hash", Adrs::wots_tw_hash(1, 2, 3, 4, 5)),
            ("adrs_wots_tw_prf", Adrs::wots_tw_prf(1, 2, 3, 4)),
            ("adrs_wots_tw_pk", Adrs::wots_tw_pk(1, 2, 3)),
            ("adrs_xmss_tree", Adrs::xmss_tree(1, 2, 3, 4)),
            ("adrs_fors_tree", Adrs::fors_tree(1, 2, 3, 4, 5)),
            ("adrs_fors_roots", Adrs::fors_roots(1, 2, 3)),
            ("adrs_fors_prf", Adrs::fors_prf(1, 2, 3, 4)),
            ("adrs_wots_c_hash", Adrs::wots_c_hash(250, u64::MAX, 3, 4)),
            ("adrs_wots_c_prf", Adrs::wots_c_prf(250, 2, 1, 5, 6)),
            ("adrs_wots_c_pk", Adrs::wots_c_pk(250, 2)),
            ("adrs_wots_c_grind", Adrs::wots_c_grind(250, 2)),
            ("adrs_fxmss_tree", Adrs::fxmss_tree(250, 2)),
        ];
        for (name, adrs) in cases {
            assert_eq!(adrs.0.as_slice(), reference::get(name), "{name}");
        }
    }
}
