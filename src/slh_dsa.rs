//! The stateless SLH-DSA component: FORS under the hypertree.

use crate::fors::*;
use crate::hash::*;
use crate::params::*;
use crate::utils::from_bytes;
use crate::xmss::*;

/// Derives the FORS digest, bottom-layer XMSS tree index and FORS keypair index
/// from `message`.
pub fn slh_dsa_digest_message(
    r: &[u8; 16],
    pk_seed: &[u8; 16],
    sl_root: &[u8; 16],
    message: &[u8],
) -> ([u8; FORS_DIGEST_SIZE], u64, u32) {
    let digest = h_msg_sl(r, pk_seed, sl_root, message);
    let (fors_digest, rest) = digest.split_at(FORS_DIGEST_SIZE);
    let (tree_index_digest, rest) = rest.split_at(SPHX_DIGEST_TREE_INDEX_SIZE);
    let leaf_index_digest = &rest[..SPHX_DIGEST_LEAF_INDEX_SIZE];
    let tree_index = from_bytes(tree_index_digest) % (1 << SPHX_TREE_INDEX_BITS);
    let leaf_index = from_bytes(leaf_index_digest) % (1 << SPHX_XMSS_HEIGHT);
    (
        fors_digest.try_into().unwrap(),
        tree_index,
        leaf_index as u32,
    )
}

/// `0 || len(ctx) || ctx || message`.
///
/// # Panics
/// If `ctx` is longer than 255 bytes.
pub(crate) fn contextualize(ctx: &[u8], message: &[&[u8]]) -> Vec<u8> {
    let ctx_len = u8::try_from(ctx.len()).expect("ctx longer than 255 bytes");
    [&[0, ctx_len], ctx, &message.concat()].concat()
}

/// Returns a `SPHX_SIGNATURE_SIZE`-byte signature. `opt_rand` of `None` selects
/// deterministic signing.
///
/// # Panics
/// If `ctx` is longer than 255 bytes.
pub fn slh_dsa_sign(
    message: &[u8],
    ctx: &[u8],
    sk_seed: &[u8; 16],
    sk_prf: &[u8; 16],
    pk_seed: &[u8; 16],
    sl_root: &[u8; 16],
    opt_rand: Option<&[u8; 16]>,
) -> Vec<u8> {
    let contextualized_msg = contextualize(ctx, &[message]);
    let r = prf_msg_sl(sk_prf, opt_rand.unwrap_or(pk_seed), &contextualized_msg);
    let (fors_digest, tree_index, leaf_index) =
        slh_dsa_digest_message(&r, pk_seed, sl_root, &contextualized_msg);

    let fors_signature = fors_sign(&fors_digest, sk_seed, pk_seed, 0, tree_index, leaf_index);
    let fors_pubkey = fors_pubkey_from_sig(
        &fors_signature,
        &fors_digest,
        pk_seed,
        0,
        tree_index,
        leaf_index,
    );
    let hypertree_signature =
        hypertree_sign(&fors_pubkey, sk_seed, pk_seed, tree_index, leaf_index);

    [&r[..], &fors_signature, &hypertree_signature].concat()
}

/// Rejects any `signature` not `SPHX_SIGNATURE_SIZE` bytes long.
///
/// # Panics
/// If `ctx` is longer than 255 bytes.
pub fn slh_dsa_verify(
    message: &[u8],
    signature: &[u8],
    ctx: &[u8],
    pk_seed: &[u8; 16],
    sl_root: &[u8; 16],
) -> bool {
    let contextualized_msg = contextualize(ctx, &[message]);
    if signature.len() != SPHX_SIGNATURE_SIZE {
        return false;
    }
    let (r, rest) = signature.split_at(16);
    let (fors_signature, hypertree_signature) = rest.split_at(FORS_SIGNATURE_SIZE);

    let (fors_digest, tree_index, leaf_index) =
        slh_dsa_digest_message(r.try_into().unwrap(), pk_seed, sl_root, &contextualized_msg);
    let fors_pubkey = fors_pubkey_from_sig(
        fors_signature,
        &fors_digest,
        pk_seed,
        0,
        tree_index,
        leaf_index,
    );
    hypertree_verify(
        &fors_pubkey,
        hypertree_signature,
        pk_seed,
        tree_index,
        leaf_index,
        sl_root,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reference::{self, *};

    #[test]
    fn digest_message_matches_reference() {
        let (fors_digest, tree_index, leaf_index) =
            slh_dsa_digest_message(&NODE, &PK_SEED, &MSG16, M);
        assert_eq!(
            fors_digest.to_vec(),
            reference::get("slh_dsa_digest_message_fors_digest")
        );
        assert_eq!(
            tree_index.to_be_bytes().to_vec(),
            reference::get("slh_dsa_digest_message_tree_index")
        );
        assert_eq!(
            u64::from(leaf_index).to_be_bytes().to_vec(),
            reference::get("slh_dsa_digest_message_leaf_index")
        );
    }

    #[test]
    fn sign_verify_roundtrip() {
        let sl_root = xmss_node(
            &SK_SEED,
            0,
            SPHX_XMSS_HEIGHT as u32,
            &PK_SEED,
            SPHX_LAYER_COUNT as u8 - 1,
            0,
        );
        let sig = slh_dsa_sign(
            M,
            b"ctx",
            &SK_SEED,
            &SK_PRF,
            &PK_SEED,
            &sl_root,
            Some(&NODE),
        );
        assert_eq!(sig.len(), SPHX_SIGNATURE_SIZE);
        assert!(slh_dsa_verify(M, &sig, b"ctx", &PK_SEED, &sl_root));
        assert!(!slh_dsa_verify(M, &sig, b"", &PK_SEED, &sl_root));
        assert!(!slh_dsa_verify(M, &sig[1..], b"ctx", &PK_SEED, &sl_root));
    }
}
