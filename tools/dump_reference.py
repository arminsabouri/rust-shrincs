"""
Dump known-answer values for SHRINCS building blocks from the shrincs-bip
reference implementation, one `name=hex` line each.

Usage: python3 tools/dump_reference.py <path to shrincs-bip>

The inputs below are mirrored in the Rust unit tests that read the output.
"""
import sys

sys.path.insert(0, sys.argv[1])
from impl import shrincs as s  # noqa: E402

PK_SEED = bytes(range(0, 16))
SK_SEED = bytes(range(16, 32))
SK_PRF = bytes(range(32, 48))
NODE = bytes(range(48, 64))
MSG16 = bytes(range(64, 80))
DIGEST = s.sha256(b"digest")
M = b"message"


def u64(x: int) -> bytes:
  return s.to_bytes(x, 8)


def ok(r):
  assert not isinstance(r, s.Err), r
  return r


def out(name: str, value: bytes) -> None:
  print(f"{name}={value.hex()}")


# Addresses
out("adrs_wots_tw_hash", s.WotsTwHash(1, 2, 3, 4, 5).serialize())
out("adrs_wots_tw_prf", s.WotsTwPrf(1, 2, 3, 4).serialize())
out("adrs_wots_tw_pk", s.WotsTwPk(1, 2, 3).serialize())
out("adrs_xmss_tree", s.XmssTree(1, 2, 3, 4).serialize())
out("adrs_fors_tree", s.ForsTree(1, 2, 3, 4, 5).serialize())
out("adrs_fors_roots", s.ForsRoots(1, 2, 3).serialize())
out("adrs_fors_prf", s.ForsPrf(1, 2, 3, 4).serialize())
out("adrs_wots_c_hash", s.WotsCHash(250, 2**64 - 1, 3, 4).serialize())
out("adrs_wots_c_prf", s.WotsCPrf(250, 2, 1, 5, 6).serialize())
out("adrs_wots_c_pk", s.WotsCPk(250, 2).serialize())
out("adrs_wots_c_grind", s.WotsCGrind(250, 2).serialize())
out("adrs_fxmss_tree", s.FxmssTree(250, 2).serialize())

# Hash and pseudorandom functions
out("hmac_sha256", s.hmac_sha256(SK_PRF, M))
out("t_sl", s.T_sl(PK_SEED, s.WotsTwPk(1, 2, 3), bytes(i % 256 for i in range(s.WOTS_TW_CHAINS_SIZE))))
out("t_sf", s.T_sf(PK_SEED, s.WotsCPk(250, 2), bytes(i % 256 for i in range(s.WOTS_C_CHAINS_SIZE))))
out("t_k", s.T_k(PK_SEED, s.ForsRoots(1, 2, 3), bytes(i % 256 for i in range(s.SPHX_FORS_COUNT * 16))))
out("f", s.F(PK_SEED, s.WotsTwHash(1, 2, 3, 4, 5), NODE))
out("h", s.H(PK_SEED, s.XmssTree(1, 2, 3, 4), NODE + MSG16))
out("h_grind", s.H_grind(PK_SEED, s.WotsCGrind(250, 2), DIGEST, 0x1234))
out("prf", s.PRF(PK_SEED, SK_SEED, s.WotsTwPrf(1, 2, 3, 4)))
out("h_msg_sl", s.H_msg_sl(NODE, PK_SEED, MSG16, M))
out("h_msg_sf", s.H_msg_sf(NODE, PK_SEED, MSG16, 250, 3, M))
out("prf_msg_sl", s.PRF_msg_sl(SK_PRF, NODE, M))
out("prf_msg_sf", s.PRF_msg_sf(SK_PRF, PK_SEED, 250, 3, M))

# WOTS
out("wots_tw_chain_iter", s.wots_tw_chain_iter(NODE, 3, 12, PK_SEED, 2, 5, 7, 9))
out("wots_c_chain_iter", s.wots_c_chain_iter(NODE, 2, 15, PK_SEED, 250, 1, 4))
out("wots_tw_message_to_indexes", bytes(s.wots_tw_message_to_indexes(MSG16)))
out("wots_tw_pubkey_gen", s.wots_tw_pubkey_gen(SK_SEED, PK_SEED, 1, 3, 5))
out("wots_tw_sign", s.wots_tw_sign(MSG16, SK_SEED, PK_SEED, 1, 3, 5))
counter, indexes = ok(s.wots_c_grind_to_constant_sum(PK_SEED, DIGEST, 250, 1))
out("wots_c_grind_counter", u64(counter))
out("wots_c_grind_indexes", bytes(indexes))
out("wots_c_pubkey_gen", s.wots_c_pubkey_gen(SK_SEED, PK_SEED, 250, 1, 0, 5))
out("wots_c_sign", ok(s.wots_c_sign(DIGEST, SK_SEED, PK_SEED, 250, 1, 0, 5)))

# XMSS
out("xmss_node", s.xmss_node(SK_SEED, 1, 3, PK_SEED, 1, 2))
out("xmss_sign", s.xmss_sign(MSG16, SK_SEED, 5, PK_SEED, 1, 2))

# FORS
fors_digest = DIGEST[:s.FORS_DIGEST_SIZE]
out("fors_node", s.fors_node(SK_SEED, 3, 2, PK_SEED, 0, 7, 9))
out("fors_sign", s.fors_sign(fors_digest, SK_SEED, PK_SEED, 0, 7, 9))

# SLH-DSA
fors_digest, tree_index, leaf_index = s.slh_dsa_digest_message(NODE, PK_SEED, MSG16, M)
out("slh_dsa_digest_message_fors_digest", fors_digest)
out("slh_dsa_digest_message_tree_index", u64(tree_index))
out("slh_dsa_digest_message_leaf_index", u64(leaf_index))

# FXMSS
B, U = s.FXMSS_SHAPE_BALANCED, s.FXMSS_SHAPE_UNBALANCED
out("fxmss_node_balanced", s.fxmss_node(SK_SEED, 1, 253, PK_SEED, B, 5))
out("fxmss_node_unbalanced", s.fxmss_node(SK_SEED, 0, 252, PK_SEED, U, 6))
out("fxmss_sign_balanced", ok(s.fxmss_sign(DIGEST, SK_SEED, 2, 250, PK_SEED, B, 5)))
out("fxmss_sign_unbalanced", ok(s.fxmss_sign(DIGEST, SK_SEED, 1, 253, PK_SEED, U, 6)))
