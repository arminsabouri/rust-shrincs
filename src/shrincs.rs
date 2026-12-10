//! SHRINCS key generation, signing and verification.

use crate::Error;
use crate::fxmss::*;
use crate::params::*;
use crate::xmss::*;

/// Validates a 2-byte FXMSS structure and splits it into shape and depth.
fn parse_sf_structure(sf_structure: [u8; 2]) -> Result<(u8, u8), Error> {
    let [tree_shape, tree_depth] = sf_structure;
    let valid = match tree_shape {
        FXMSS_SHAPE_UNBALANCED => tree_depth != 0,
        FXMSS_SHAPE_BALANCED => tree_depth != 0 && tree_depth <= BXMSS_MAX_DEPTH,
        _ => false,
    };
    valid
        .then_some((tree_shape, tree_depth))
        .ok_or(Error::InvalidFxmssStructure)
}

/// Computes an 82-byte secret key and a 48-byte public key from a `seed`
/// sampled from a CSRNG and the stateful tree `sf_structure`, a shape byte then
/// a depth byte.
///
/// A balanced tree of depth `d` costs `2**d` WOTS+C key generations, so
/// `sf_structure` must come from a trusted source.
pub fn shrincs_keygen(
    seed: &[u8; 48],
    sf_structure: [u8; 2],
) -> Result<([u8; 82], [u8; 48]), Error> {
    let (tree_shape, tree_depth) = parse_sf_structure(sf_structure)?;
    let sk_seed = seed[0..16].try_into().unwrap();
    let sk_prf: &[u8] = &seed[16..32];
    let pk_seed = seed[32..48].try_into().unwrap();

    let sl_root = xmss_node(
        sk_seed,
        0,
        SPHX_XMSS_HEIGHT as u32,
        pk_seed,
        SPHX_LAYER_COUNT as u8 - 1,
        0,
    );
    let sf_root = fxmss_node(sk_seed, 0, FXMSS_HEIGHT, pk_seed, tree_shape, tree_depth);

    let seckey = [
        &sk_seed[..],
        sk_prf,
        pk_seed,
        &sl_root,
        &sf_structure,
        &sf_root,
    ]
    .concat();
    let pubkey = [&pk_seed[..], &sl_root, &sf_root].concat();
    Ok((seckey.try_into().unwrap(), pubkey.try_into().unwrap()))
}

/// The public key stored in a secret key: `pk_seed || sl_root || sf_root`.
pub fn shrincs_pubkey_from_seckey(shrincs_seckey: &[u8; 82]) -> [u8; 48] {
    [&shrincs_seckey[32..64], &shrincs_seckey[66..82]]
        .concat()
        .try_into()
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_structures() {
        let seed = [0; 48];
        for structure in [[0, 0], [1, 0], [1, BXMSS_MAX_DEPTH + 1], [2, 5]] {
            assert_eq!(
                shrincs_keygen(&seed, structure),
                Err(Error::InvalidFxmssStructure)
            );
        }
    }
}
