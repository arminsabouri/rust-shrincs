//! SHRINCS key generation, signing and verification.

use crate::Error;
use crate::fxmss::*;
use crate::hash::*;
use crate::params::*;
use crate::slh_dsa::*;
use crate::utils::*;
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

/// The position `(index, height)` of the WOTS+C leaf `state_ctr` selects, or
/// `None` if `state_ctr` is `None` or past the last leaf of the tree.
///
/// # Panics
/// If `sf_structure` is invalid.
pub fn shrincs_sf_leaf_select(sf_structure: [u8; 2], state_ctr: Option<u64>) -> Option<(u64, u8)> {
    let (tree_shape, tree_depth) = parse_sf_structure(sf_structure).expect("invalid sf_structure");
    let state_ctr = state_ctr?;
    let depth = u64::from(tree_depth);

    if tree_shape == FXMSS_SHAPE_UNBALANCED {
        if state_ctr == depth {
            return Some((0, FXMSS_HEIGHT - tree_depth));
        } else if state_ctr < depth {
            return Some((1, FXMSS_HEIGHT - 1 - state_ctr as u8));
        }
    } else if tree_depth >= FXMSS_INDEX_BITS || state_ctr < 1 << tree_depth {
        // At the index width, every counter selects a leaf.
        return Some((state_ctr, FXMSS_HEIGHT - tree_depth));
    }
    None
}

/// Byte width of the encoded leaf index at `leaf_depth`.
fn leaf_index_size(leaf_depth: u8) -> usize {
    ceildiv(leaf_depth.min(FXMSS_INDEX_BITS).into(), 8)
}

/// Signs `message` under `ctx`, on the stateful path when `state_ctr` selects a
/// leaf and on the stateless path otherwise. `opt_rand` of `None` makes
/// stateless signing deterministic; the stateful path ignores it.
///
/// Signing two different `(message, ctx)` pairs with the same `state_ctr`
/// breaks the key: the caller must durably advance the counter before
/// releasing a signature.
pub fn shrincs_sign(
    message: &[u8],
    ctx: &[u8],
    shrincs_seckey: &[u8; 82],
    state_ctr: Option<u64>,
    opt_rand: Option<&[u8; 16]>,
) -> Result<Vec<u8>, Error> {
    if ctx.len() > 255 {
        return Err(Error::ContextTooLong);
    }
    let sk_seed = shrincs_seckey[0..16].try_into().unwrap();
    let sk_prf = shrincs_seckey[16..32].try_into().unwrap();
    let pk_seed = shrincs_seckey[32..48].try_into().unwrap();
    let sl_root: &[u8; 16] = shrincs_seckey[48..64].try_into().unwrap();
    let sf_structure = shrincs_seckey[64..66].try_into().unwrap();
    let sf_root: &[u8; 16] = shrincs_seckey[66..82].try_into().unwrap();

    let (tree_shape, tree_depth) = parse_sf_structure(sf_structure)?;

    let Some((leaf_index, leaf_height)) = shrincs_sf_leaf_select(sf_structure, state_ctr) else {
        // Bind the stateless signature to the stateful keypair.
        let bound_message = [sf_root, message].concat();
        let sig = slh_dsa_sign(
            &bound_message,
            ctx,
            sk_seed,
            sk_prf,
            pk_seed,
            sl_root,
            opt_rand,
        );
        return Ok([&[FXMSS_HEIGHT], &sig[..]].concat());
    };

    // Bind the stateful signature to the stateless keypair and context.
    let bound_message = contextualize(ctx, &[sl_root, message]);
    let r = prf_msg_sf(sk_prf, pk_seed, leaf_height, leaf_index, &bound_message);
    let message_digest = h_msg_sf(
        &r,
        pk_seed,
        sf_root,
        leaf_height,
        leaf_index,
        &bound_message,
    );
    let fxmss_signature = fxmss_sign(
        &message_digest,
        sk_seed,
        leaf_index,
        leaf_height,
        pk_seed,
        tree_shape,
        tree_depth,
    )?;

    let leaf_index_bytes = to_bytes(leaf_index, leaf_index_size(FXMSS_HEIGHT - leaf_height));
    Ok([&[leaf_height], &r[..], &leaf_index_bytes, &fxmss_signature].concat())
}

/// Whether `signature` is a valid stateful or stateless signature on `message`
/// and `ctx` under `shrincs_pubkey`. Malformed inputs of any length are
/// rejected.
pub fn shrincs_verify(message: &[u8], signature: &[u8], ctx: &[u8], shrincs_pubkey: &[u8]) -> bool {
    if ctx.len() > 255 {
        return false;
    }
    let Ok(shrincs_pubkey) = <&[u8; 48]>::try_from(shrincs_pubkey) else {
        return false;
    };
    let pk_seed = shrincs_pubkey[0..16].try_into().unwrap();
    let sl_root: &[u8; 16] = shrincs_pubkey[16..32].try_into().unwrap();
    let sf_root: &[u8; 16] = shrincs_pubkey[32..48].try_into().unwrap();

    let Some((&indicator, rest)) = signature.split_first() else {
        return false;
    };

    if indicator == FXMSS_HEIGHT {
        // Stateless signatures must be bound to the stateful keypair.
        return slh_dsa_verify(&[sf_root, message].concat(), rest, ctx, pk_seed, sl_root);
    }

    if !(SHRINCS_SF_SIGNATURE_SIZE_MIN..=SHRINCS_SF_SIGNATURE_SIZE_MAX).contains(&signature.len()) {
        return false;
    }
    let leaf_height = indicator;
    let leaf_depth = FXMSS_HEIGHT - leaf_height;
    let (r, rest) = rest.split_at(16);
    let (leaf_index_bytes, fxmss_signature) = rest.split_at(leaf_index_size(leaf_depth));
    let leaf_index = from_bytes(leaf_index_bytes);

    // At the index width or deeper, every encoded index fits.
    if leaf_depth < FXMSS_INDEX_BITS && leaf_index >= 1 << leaf_depth {
        return false;
    }
    if fxmss_signature.len() != 2 + WOTS_C_CHAINS_SIZE + 16 * usize::from(leaf_depth) {
        return false;
    }

    let bound_message = contextualize(ctx, &[sl_root, message]);
    let message_digest = h_msg_sf(
        r.try_into().unwrap(),
        pk_seed,
        sf_root,
        leaf_height,
        leaf_index,
        &bound_message,
    );
    fxmss_pubkey_from_sig(
        leaf_index,
        leaf_height,
        fxmss_signature,
        &message_digest,
        pk_seed,
    ) == Some(*sf_root)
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

    #[test]
    fn each_unbalanced_counter_selects_a_distinct_leaf() {
        for depth in 1..=255u8 {
            let structure = [FXMSS_SHAPE_UNBALANCED, depth];
            let mut leaves: Vec<_> = (0..=u64::from(depth))
                .map(|ctr| shrincs_sf_leaf_select(structure, Some(ctr)).unwrap())
                .collect();
            leaves.sort();
            leaves.dedup();
            assert_eq!(leaves.len(), usize::from(depth) + 1);
            assert_eq!(
                shrincs_sf_leaf_select(structure, Some(u64::from(depth) + 1)),
                None
            );
        }
        assert_eq!(
            shrincs_sf_leaf_select([FXMSS_SHAPE_UNBALANCED, 255], None),
            None
        );
    }

    #[test]
    fn balanced_counter_range() {
        assert_eq!(
            shrincs_sf_leaf_select([FXMSS_SHAPE_BALANCED, 5], Some(31)),
            Some((31, 250))
        );
        assert_eq!(
            shrincs_sf_leaf_select([FXMSS_SHAPE_BALANCED, 5], Some(32)),
            None
        );
        assert_eq!(
            shrincs_sf_leaf_select([FXMSS_SHAPE_BALANCED, 64], Some(u64::MAX)),
            Some((u64::MAX, 191))
        );
    }
}
