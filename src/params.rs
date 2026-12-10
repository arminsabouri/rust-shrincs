//! SHRINCS parameters and the constants derived from them.

pub const WOTS_C_CHAIN_BITS: usize = 4;
pub const WOTS_TW_CHAIN_BITS: usize = 4;
pub const SPHX_LAYER_COUNT: usize = 5;
pub const SPHX_XMSS_HEIGHT: usize = 9;
pub const SPHX_FORS_HEIGHT: usize = 13;
pub const SPHX_FORS_COUNT: usize = 10;
pub const FXMSS_HEIGHT: u8 = 255;
pub const BXMSS_MAX_DEPTH: u8 = 64;
pub const FXMSS_INDEX_BITS: u8 = 64;

const _: () = assert!(BXMSS_MAX_DEPTH <= FXMSS_INDEX_BITS);

pub const STATELESS_SIGNATURE_BUDGET: u64 = 1 << 40;
pub const SHRINCS_SECURITY_BITS: usize = 128;

pub const fn ceildiv(a: usize, b: usize) -> usize {
    a.div_ceil(b)
}

pub const WOTS_TW_CHAIN_COUNT1: usize = ceildiv(128, WOTS_TW_CHAIN_BITS);
pub const WOTS_TW_CHECKSUM_MAX: usize = WOTS_TW_CHAIN_COUNT1 * ((1 << WOTS_TW_CHAIN_BITS) - 1);
pub const WOTS_TW_CHAIN_COUNT2: usize = {
    let mut count = 1;
    let mut n = 1;
    while n < WOTS_TW_CHAIN_COUNT1 && WOTS_TW_CHAIN_BITS * n < usize::BITS as usize {
        if 1 << (WOTS_TW_CHAIN_BITS * n) <= WOTS_TW_CHECKSUM_MAX {
            count += 1;
        }
        n += 1;
    }
    count
};
pub const WOTS_TW_CHAIN_COUNT: usize = WOTS_TW_CHAIN_COUNT1 + WOTS_TW_CHAIN_COUNT2;
pub const WOTS_TW_CHAINS_SIZE: usize = WOTS_TW_CHAIN_COUNT * 16;
pub const WOTS_C_CHAIN_COUNT: usize = ceildiv(128, WOTS_C_CHAIN_BITS);
pub const WOTS_C_CHAINS_SIZE: usize = WOTS_C_CHAIN_COUNT * 16;
pub const WOTS_C_CONSTANT_SUM: usize = ceildiv(
    (WOTS_C_CHAIN_COUNT - 1) * ((1 << WOTS_C_CHAIN_BITS) - 1) + (1 << WOTS_C_CHAIN_BITS)
        - (1 << (WOTS_C_CHAIN_BITS * WOTS_C_CHAIN_COUNT - 128)),
    2,
);
pub const SPHX_XMSS_SIGNATURE_SIZE: usize = WOTS_TW_CHAINS_SIZE + 16 * SPHX_XMSS_HEIGHT;
pub const HYPERTREE_SIGNATURE_SIZE: usize = SPHX_LAYER_COUNT * SPHX_XMSS_SIGNATURE_SIZE;
pub const FXMSS_SIGNATURE_SIZE_MIN: usize = 2 + WOTS_C_CHAINS_SIZE + 16;
pub const FXMSS_SIGNATURE_SIZE_MAX: usize = 2 + WOTS_C_CHAINS_SIZE + 16 * FXMSS_HEIGHT as usize;
pub const SHRINCS_SF_SIGNATURE_SIZE_MIN: usize = 1 + 16 + 1 + FXMSS_SIGNATURE_SIZE_MIN;
pub const SHRINCS_SF_SIGNATURE_SIZE_MAX: usize = 1 + 16 + 8 + FXMSS_SIGNATURE_SIZE_MAX;
pub const FORS_DIGEST_SIZE: usize = ceildiv(SPHX_FORS_COUNT * SPHX_FORS_HEIGHT, 8);
pub const FORS_SIGNATURE_SIZE: usize = 16 * SPHX_FORS_COUNT * (SPHX_FORS_HEIGHT + 1);
pub const SPHX_TREE_INDEX_BITS: usize = SPHX_XMSS_HEIGHT * (SPHX_LAYER_COUNT - 1);
pub const SPHX_DIGEST_TREE_INDEX_SIZE: usize = ceildiv(SPHX_TREE_INDEX_BITS, 8);
pub const SPHX_DIGEST_LEAF_INDEX_SIZE: usize = ceildiv(SPHX_XMSS_HEIGHT, 8);
pub const SPHX_DIGEST_PREFIX_SIZE: usize =
    FORS_DIGEST_SIZE + SPHX_DIGEST_TREE_INDEX_SIZE + SPHX_DIGEST_LEAF_INDEX_SIZE;
pub const SPHX_SIGNATURE_SIZE: usize = 16 + FORS_SIGNATURE_SIZE + HYPERTREE_SIGNATURE_SIZE;
pub const SHRINCS_SL_SIGNATURE_SIZE: usize = 1 + SPHX_SIGNATURE_SIZE;

// Stateful signatures must not exceed the size of stateless signatures.
const _: () = assert!(SHRINCS_SF_SIGNATURE_SIZE_MAX < SHRINCS_SL_SIGNATURE_SIZE);

pub const FXMSS_SHAPE_UNBALANCED: u8 = 0;
pub const FXMSS_SHAPE_BALANCED: u8 = 1;

pub const SL_WOTS_TW_HASH: u8 = 0;
pub const SL_WOTS_TW_PK: u8 = 1;
pub const SL_XMSS_TREE: u8 = 2;
pub const SL_FORS_TREE: u8 = 3;
pub const SL_FORS_ROOTS: u8 = 4;
pub const SL_WOTS_TW_PRF: u8 = 5;
pub const SL_FORS_PRF: u8 = 6;
pub const SF_WOTS_C_HASH: u8 = 16;
pub const SF_WOTS_C_PK: u8 = 17;
pub const SF_FXMSS_TREE: u8 = 18;
pub const SF_WOTS_C_PRF: u8 = 21;
pub const SF_WOTS_C_GRIND: u8 = 22;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derived_constants_match_reference() {
        assert_eq!(WOTS_TW_CHAIN_COUNT1, 32);
        assert_eq!(WOTS_TW_CHECKSUM_MAX, 480);
        assert_eq!(WOTS_TW_CHAIN_COUNT2, 3);
        assert_eq!(WOTS_TW_CHAIN_COUNT, 35);
        assert_eq!(WOTS_TW_CHAINS_SIZE, 560);
        assert_eq!(WOTS_C_CHAIN_COUNT, 32);
        assert_eq!(WOTS_C_CHAINS_SIZE, 512);
        assert_eq!(WOTS_C_CONSTANT_SUM, 240);
        assert_eq!(SPHX_XMSS_SIGNATURE_SIZE, 704);
        assert_eq!(HYPERTREE_SIGNATURE_SIZE, 3520);
        assert_eq!(FXMSS_SIGNATURE_SIZE_MIN, 530);
        assert_eq!(FXMSS_SIGNATURE_SIZE_MAX, 4594);
        assert_eq!(SHRINCS_SF_SIGNATURE_SIZE_MIN, 548);
        assert_eq!(SHRINCS_SF_SIGNATURE_SIZE_MAX, 4619);
        assert_eq!(FORS_DIGEST_SIZE, 17);
        assert_eq!(FORS_SIGNATURE_SIZE, 2240);
        assert_eq!(SPHX_TREE_INDEX_BITS, 36);
        assert_eq!(SPHX_DIGEST_TREE_INDEX_SIZE, 5);
        assert_eq!(SPHX_DIGEST_LEAF_INDEX_SIZE, 2);
        assert_eq!(SPHX_DIGEST_PREFIX_SIZE, 24);
        assert_eq!(SPHX_SIGNATURE_SIZE, 5776);
        assert_eq!(SHRINCS_SL_SIGNATURE_SIZE, 5777);
    }
}
