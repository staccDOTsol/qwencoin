#!/usr/bin/env python3
"""Comprehensive verification suite for `weight_schnorr_taproot.py` (ZERO hashlib).

Verifies:
  1. `sys.modules['hashlib'] = None` (plus `_hashlib`, `_sha256`, `_sha512`, `hmac`, `ssl`)
     poisoned-import pass executing live BIP-340, BIP-341, BIP-119 CTV, and BondSpec checks.
  2. Strict AST zero-hashlib / zero-external-crypto audit across runtime and module sources.
  3. Weight-resident SHA-256 FIPS 180-4 exactness across both `<= 120 B` direct
     `ErgoQwencoinWeights.sha256_bytes()` frames and `> 120 B` weight-resident streaming
     block compression (`schedule` / `round` / `feed`).
  4. All 19 official BIP-340 test vectors (`#0..#18`, including arbitrary-length 0 B, 1 B,
     17 B, 32 B, and 100 B messages plus all 10 negative verification edge cases) and extra
     multi-block messages (256 B, 512 B).
  5. Official BIP-341 Taproot test vectors (`TapTweak`, `TapLeaf`, `TapBranch`, control blocks,
     Bech32m addresses, and tweaked key-path signing & verification).
  6. Qwencoin Graph slashable-bond covenant verification (Stage-1 / Stage-2 P2TR + BIP-119 CTV,
     `qwg/id` registration signatures, equivocation and lie slash fraud proofs).
  7. Live `--ablate=round` (plus `schedule` and `feed`) break proof via both API and CLI.
  8. Strict OPSEC & hygiene audit (zero local paths, zero secrets, zero `__pycache__`).
"""
from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

_THIS_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _THIS_DIR.parents[1]
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

import weight_schnorr_taproot as wst  # noqa: E402

# All 19 official BIP-340 test vectors (indices 0..18 from bitcoin/bips bip-0340/test-vectors.csv)
# Tuple: (index, seckey_hex, pubkey_hex, aux_hex, msg_hex, sig_hex, expected_valid, comment)
BIP340_OFFICIAL_VECTORS: tuple[tuple[int, str, str, str, str, str, bool, str], ...] = (
    (
        0,
        "0000000000000000000000000000000000000000000000000000000000000003",
        "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA8215"
        "25F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0",
        True,
        "standard 32B zero message",
    ),
    (
        1,
        "B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF",
        "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
        "0000000000000000000000000000000000000000000000000000000000000001",
        "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
        "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE3341"
        "8906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A",
        True,
        "standard 32B vector #1",
    ),
    (
        2,
        "C90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B14E5C9",
        "DD308AFEC5777E13121FA72B9CC1B7CC0139715309B086C960E18FD969774EB8",
        "C87AA53824B4D7AE2EB035A2B5BBBCCC080E76CDC6D1692C4B0B62D798E6D906",
        "7E2D58D8B3BCDF1ABADEC7829054F90DDA9805AAB56C77333024B9D0A508B75C",
        "5831AAEED7B44BB74E5EAB94BA9D4294C49BCF2A60728D8B4C200F50DD313C1B"
        "AB745879A5AD954A72C45A91C3A51D3C7ADEA98D82F8481E0E1E03674A6F3FB7",
        True,
        "standard 32B vector #2 with odd P.y negation",
    ),
    (
        3,
        "0B432B2677937381AEF05BB02A66ECD012773062CF3FA2549E44F58ED2401710",
        "25D1DFF95105F5253C4022F628A996AD3A0D95FBF21D468A1B33F8C160D8F517",
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
        "7EB0509757E246F19449885651611CB965ECC1A187DD51B64FDA1EDC9637D5EC"
        "97582B9CB13DB3933705B32BA982AF5AF25FD78881EBB32771FC5922EFC66EA3",
        True,
        "fails if msg is reduced modulo p or n",
    ),
    (
        4,
        "",
        "D69C3509BB99E412E68B0FE8544E72837DFA30746D8BE2AA65975F29D22DC7B9",
        "",
        "4DF3C3F68FCC83B27E9D42C90431A72499F17875C81A599B566C9889B9696703",
        "00000000000000000000003B78CE563F89A0ED9414F5AA28AD0D96D6795F9C63"
        "76AFB1548AF603B3EB45C9F8207DEE1060CB71C04E80F593060B07D28308D7F4",
        True,
        "verify-only valid signature with leading-zero R.x",
    ),
    (
        5,
        "",
        "EEFDEA4CDB677750A420FEE807EACF21EB9898AE79B9768766E4FAA04A2D4A34",
        "",
        "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
        "6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E177769"
        "69E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B",
        False,
        "public key not on the curve",
    ),
    (
        6,
        "",
        "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
        "",
        "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
        "FFF97BD5755EEEA420453A14355235D382F6472F8568A18B2F057A1460297556"
        "3CC27944640AC607CD107AE10923D9EF7A73C643E166BE5EBEAFA34B1AC553E2",
        False,
        "has_even_y(R) is false",
    ),
    (
        7,
        "",
        "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
        "",
        "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
        "1FA62E331EDBC21C394792D2AB1100A7B432B013DF3F6FF4F99FCB33E0E1515F"
        "28890B3EDB6E7189B630448B515CE4F8622A954CFE545735AAEA5134FCCDB2BD",
        False,
        "negated message",
    ),
    (
        8,
        "",
        "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
        "",
        "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
        "6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E177769"
        "961764B3AA9B2FFCB6EF947B6887A226E8D7C93E00C5ED0C1834FF0D0C2E6DA6",
        False,
        "negated s value",
    ),
    (
        9,
        "",
        "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
        "",
        "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
        "0000000000000000000000000000000000000000000000000000000000000000"
        "123DDA8328AF9C23A94C1FEECFD123BA4FB73476F0D594DCB65C6425BD186051",
        False,
        "sG - eP is infinite (r=0)",
    ),
    (
        10,
        "",
        "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
        "",
        "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
        "0000000000000000000000000000000000000000000000000000000000000001"
        "7615FBAF5AE28864013C099742DEADB4DBA87F11AC6754F93780D5A1837CF197",
        False,
        "sG - eP is infinite (r=1)",
    ),
    (
        11,
        "",
        "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
        "",
        "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
        "4A298DACAE57395A15D0795DDBFD1DCB564DA82B0F269BC70A74F8220429BA1D"
        "69E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B",
        False,
        "sig[0:32] is not an X coordinate on the curve",
    ),
    (
        12,
        "",
        "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
        "",
        "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F"
        "69E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B",
        False,
        "sig[0:32] is equal to field size p",
    ),
    (
        13,
        "",
        "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
        "",
        "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
        "6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E177769"
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
        False,
        "sig[32:64] is equal to curve order n",
    ),
    (
        14,
        "",
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC30",
        "",
        "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
        "6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E177769"
        "69E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B",
        False,
        "public key is larger than field size p",
    ),
    (
        15,
        "0340034003400340034003400340034003400340034003400340034003400340",
        "778CAA53B4393AC467774D09497A87224BF9FAB6F6E68B23086497324D6FD117",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "",
        "71535DB165ECD9FBBC046E5FFAEA61186BB6AD436732FCCC25291A55895464CF"
        "6069CE26BF03466228F19A3A62DB8A649F2D560FAC652827D1AF0574E427AB63",
        True,
        "message of size 0 (arbitrary-length BIP-340)",
    ),
    (
        16,
        "0340034003400340034003400340034003400340034003400340034003400340",
        "778CAA53B4393AC467774D09497A87224BF9FAB6F6E68B23086497324D6FD117",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "11",
        "08A20A0AFEF64124649232E0693C583AB1B9934AE63B4C3511F3AE1134C6A303"
        "EA3173BFEA6683BD101FA5AA5DBC1996FE7CACFC5A577D33EC14564CEC2BACBF",
        True,
        "message of size 1 (arbitrary-length BIP-340)",
    ),
    (
        17,
        "0340034003400340034003400340034003400340034003400340034003400340",
        "778CAA53B4393AC467774D09497A87224BF9FAB6F6E68B23086497324D6FD117",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0102030405060708090A0B0C0D0E0F1011",
        "5130F39A4059B43BC7CAC09A19ECE52B5D8699D1A71E3C52DA9AFDB6B50AC370"
        "C4A482B77BF960F8681540E25B6771ECE1E5A37FD80E5A51897C5566A97EA5A5",
        True,
        "message of size 17 (arbitrary-length BIP-340)",
    ),
    (
        18,
        "0340034003400340034003400340034003400340034003400340034003400340",
        "778CAA53B4393AC467774D09497A87224BF9FAB6F6E68B23086497324D6FD117",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "99" * 100,
        "403B12B0D8555A344175EA7EC746566303321E5DBFA8BE6F091635163ECA79A8"
        "585ED3E3170807E7C03B720FC54C7B23897FCBA0E9D0B4A06894CFD249F22367",
        True,
        "message of size 100 (arbitrary-length BIP-340 -> 228 B challenge)",
    ),
)

# Official BIP-341 wallet-test-vectors.json entries (#0, #1, #2)
BIP341_OFFICIAL_VECTORS: tuple[dict[str, object], ...] = (
    {
        "entry": 0,
        "internal_pubkey": "d6889cb081036e0faefa3a35157ad71086b123b2b144b649798b494c300a961d",
        "scripts": (),
        "merkle_root": "",
        "tweak": "b86e7be8f39bab32a6f2c0443abbc210f0edac0e2c53d501b36b64437d9c6c70",
        "tweaked_pubkey": "53a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343",
        "address": "bc1p2wsldez5mud2yam29q22wgfh9439spgduvct83k3pm50fcxa5dps59h4z5",
        "control_blocks": (),
    },
    {
        "entry": 1,
        "internal_pubkey": "187791b6f712a8ea41c8ecdd0ee77fab3e85263b37e1ec18a3651926b3a6cf27",
        "scripts": ("20d85a959b0290bf19bb89ed43c916be835475d013da4b362117393e25a48229b8ac",),
        "merkle_root": "5b75adecf53548f3ec6ad7d78383bf84cc57b55a3127c72b9a2481752dd88b21",
        "tweak": "cbd8679ba636c1110ea247542cfbd964131a6be84f873f7f3b62a777528ed001",
        "tweaked_pubkey": "147c9c57132f6e7ecddba9800bb0c4449251c92a1e60371ee77557b6620f3ea3",
        "address": "bc1pz37fc4cn9ah8anwm4xqqhvxygjf9rjf2resrw8h8w4tmvcs0863sa2e586",
        "control_blocks": ("c1187791b6f712a8ea41c8ecdd0ee77fab3e85263b37e1ec18a3651926b3a6cf27",),
    },
    {
        "entry": 2,
        "internal_pubkey": "93478e9488f956df2396be2ce6c5cced75f900dfa18e7dabd2428aae78451820",
        "scripts": ("20b617298552a72ade070667e86ca63b8f5789a9fe8731ef91202a91c9f3459007ac",),
        "merkle_root": "c525714a7f49c28aedbbba78c005931a81c234b2f6c99a73e4d06082adc8bf2b",
        "tweak": "",
        "tweaked_pubkey": "e4d810fd50586274face62b8a807eb9719cef49c04177cc6b76a9a4251d5450e",
        "address": "bc1punvppl2stp38f7kwv2u2spltjuvuaayuqsthe34hd2dyy5w4g58qqfuag5",
        "control_blocks": (),
    },
)

# Verified Qwencoin Graph BondSpec Stage-1 & Stage-2 parity vectors (matched to qwencoin_graph_sdk)
QWENCOIN_BOND_PARITY_VECTORS: tuple[dict[str, object], ...] = (
    {
        "name": "alice",
        "amount": 250_000,
        "delay": 144,
        "pid": "2c3413a2a1cfff322dc8099b1df61bc55e5eb7e7fce1dd1515a26c05b4bebcbc",
        "own": "ae0414cc026ac80b704b88005d8fd14a684a277c1900fad2fd40a720abfa971a",
        "s1_spk": "51205588769f1ef2aa39ef7deea3b09d5a875ee3f731a93e442e2f2d9267986c02c2",
        "s2_spk": "512006d7e8cff34b6aef70d790a22f97b5102f8f8139778d8932730e1ba49f1a4d6f",
        "s1_addr": "bc1p2ky8d8c7724rnmmaa63mp826sa0w8ae34ylygt309kfx0xrvqtpqyea935",
        "s2_addr": "bc1pqmt73nlnfd4w7uxhjz3zl9a4zqhclqfew7xcjvnnpcd6f8c6f4hs5x87zw",
        "s1_t_burn": "e3f558e5f941257f923c6b3740a0139e63f0aec7a37f70a2a500e5c97b9f0844",
        "s1_t_unbond": "3f03d5ee42f93b7bb16e60aa9866fb53818c7ab2f5ba22ea8088ab7973c22129",
        "s2_t_burn": "529df5b05c19343cd91fe3bdd89d97d697bd9be2afda1fa5b99acf545f363fd6",
        "id_sig": (
            "4edfc8a7598f5c01240773f20d8490ad9d189d7188eabaf109dad053fa846d79"
            "429a8ea05757c5af9b7c6104ba0535815e755c954c2bbf0ff058541815bbf9a2"
        ),
    },
    {
        "name": "bob",
        "amount": 1_000_000,
        "delay": 12,
        "pid": "784c5092f4f7c3758f07523d72a3ccfb1851f40fafaeb955f2cb9969d2ec3ecc",
        "own": "38453da120da7acf68afc03d7bdff79ef55fc200e7c199bd03675802feb95fc0",
        "s1_spk": "5120754c2417a8504f80f079a4feb26a80e765ca1d0ba24cfcd93a34fe1d3b4b0045",
        "s2_spk": "51204259d720a09e6c7455b64530ed5d34406ae04c5cded335db1f8535db4852241e",
        "s1_addr": "bc1pw4xzg9ag2p8cpure5nlty65quaju58gt5fx0ekf6xnlp6w6tqpzscwkmcy",
        "s2_addr": "bc1pgfvawg9qnek8g4dkg5cw6hf5gp4wqnzummfntkcls56akjzjys0q4pg6g2",
        "s1_t_burn": "de65375d12b1f13246b25a70d4dfba3518ce67da98d9eb4874732516c5ab2f47",
        "s1_t_unbond": "0c0d834176e38d9a5a64501ce8ea47792f10d40c7787bb5df31e338d3e1faf86",
        "s2_t_burn": "92bcb3e788b8d64481cb24fc8b661f9c08c9eab2224477616df5c13ce2f2f944",
        "id_sig": (
            "92f378100b97d969ebda52d6f0a24436f5d824b88c85bccd645e90dbf393ee4f"
            "19e1f6962744858e365703074d6cb358c62c6b0c27d389fb7937d08bd50025b0"
        ),
    },
)


def _clean_subproc_env() -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUTF8"] = "1"
    return env


class WeightSchnorrTaprootTestSuite(unittest.TestCase):
    shard_path: Path
    verifier: wst.WeightSchnorrTaprootVerifier

    @classmethod
    def setUpClass(cls) -> None:
        cls.shard_path = wst.default_shard_path()
        if not cls.shard_path.is_file():
            raise FileNotFoundError(f"Missing unified circuits shard: {cls.shard_path}")
        cls.verifier = wst.WeightSchnorrTaprootVerifier.from_shard(cls.shard_path, ablate="")

    # ------------------------------------------------------------------ 1. Poisoned hashlib=None + AST
    def test_poisoned_hashlib_none_live_execution(self) -> None:
        """Prove module imports & runs BIP-340, BIP-341, CTV, and BondSpec with hashlib=None."""
        probe = "\n".join([
            "import json, sys",
            "for m in ('hashlib', '_hashlib', '_sha256', '_sha512', 'hmac', 'ssl'):",
            "    sys.modules[m] = None",
            f"sys.path.insert(0, {str(_THIS_DIR)!r})",
            "import weight_schnorr_taproot as wst",
            f"v = wst.WeightSchnorrTaprootVerifier.from_shard({str(self.shard_path)!r})",
            # 1) Direct <=56B tagged_hash (<=120B frame) + streaming >56B tagged_hash (>120B frame)
            "th_dir = v.tagged_hash('BIP0340/aux', bytes(32))",
            "th_str = v.tagged_hash('BIP0340/challenge', bytes(160))",
            "assert len(th_dir) == 32 and len(th_str) == 32",
            # 2) Official BIP-340 #0 (32B) and #18 (100B)
            "sec0 = bytes.fromhex('0000000000000000000000000000000000000000000000000000000000000003')",
            "pub0 = bytes.fromhex('F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9')",
            "sig0 = v.sign_schnorr(sec0, bytes(32), aux=bytes(32))",
            "assert v.verify_schnorr(pub0, sig0, bytes(32))",
            "sec18 = bytes.fromhex('0340034003400340034003400340034003400340034003400340034003400340')",
            "pub18 = bytes.fromhex('778CAA53B4393AC467774D09497A87224BF9FAB6F6E68B23086497324D6FD117')",
            "sig18 = v.sign_schnorr(sec18, b'\\x99' * 100, aux=bytes(32))",
            "assert v.verify_schnorr(pub18, sig18, b'\\x99' * 100)",
            # 3) BIP-341 Taproot tweak + control block
            "ik = bytes.fromhex('187791b6f712a8ea41c8ecdd0ee77fab3e85263b37e1ec18a3651926b3a6cf27')",
            "sc = bytes.fromhex('20d85a959b0290bf19bb89ed43c916be835475d013da4b362117393e25a48229b8ac')",
            "b = v.build_taproot_output(ik, [sc])",
            "assert b.tweak_result.output_pubkey.hex() == '147c9c57132f6e7ecddba9800bb0c4449251c92a1e60371ee77557b6620f3ea3'",
            "assert v.verify_taproot_control_block(b.tweak_result.output_pubkey, sc, b.control_blocks[0])",
            # 4) BIP-119 CTV + Qwencoin BondSpec
            "_, pid = v.keypair_from_seed(b'alice')",
            "_, own = v.keypair_from_seed(b'alice/own')",
            "spec = wst.BondCovenantSpec(pid=pid, own=own, amount=250_000, delay=144)",
            "deriv = v.derive_bond_covenant(spec)",
            "assert deriv.stage1_address == 'bc1p2ky8d8c7724rnmmaa63mp826sa0w8ae34ylygt309kfx0xrvqtpqyea935'",
            "st = v.engine.stats()",
            "assert st['direct_calls_le_120b'] > 0 and st['streaming_calls_gt_120b'] > 0",
            "assert st['tagged_direct_le_56b_msg'] > 0 and st['tagged_streaming_gt_56b_msg'] > 0",
            "print('POISON_EXEC_OK:' + json.dumps(st))",
        ])
        proc = subprocess.run(
            [sys.executable, "-B", "-c", probe],
            cwd=str(_THIS_DIR),
            env=_clean_subproc_env(),
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}\nstdout={proc.stdout}")
        self.assertIn("POISON_EXEC_OK:", proc.stdout)

    def test_ast_zero_hashlib_and_external_crypto(self) -> None:
        """Audit AST of module, test suite, and runtime for ZERO hashlib/crypto imports."""
        forbidden = {
            "hashlib",
            "_hashlib",
            "_sha256",
            "_sha512",
            "hmac",
            "secrets",
            "ssl",
            "Crypto",
            "Cryptodome",
            "cryptography",
            "coincurve",
            "ecdsa",
            "nacl",
            "importlib",
        }
        targets = (
            _THIS_DIR / "weight_schnorr_taproot.py",
            _THIS_DIR / "test_weight_schnorr.py",
            _REPO_ROOT / "qwencoin_ergo_runtime.py",
        )
        for path in targets:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, forbidden, f"{path.name}: import {alias.name}")
                elif isinstance(node, ast.ImportFrom):
                    top = (node.module or "").split(".")[0]
                    self.assertNotIn(top, forbidden, f"{path.name}: from {node.module}")
                elif isinstance(node, ast.Call):
                    fn = node.func.id if isinstance(node.func, ast.Name) else (
                        node.func.attr if isinstance(node.func, ast.Attribute) else ""
                    )
                    self.assertNotIn(fn, {"__import__", "import_module"}, f"{path.name}: {fn}()")
                elif isinstance(node, ast.Attribute):
                    if isinstance(node.value, ast.Name):
                        self.assertNotIn(node.value.id, forbidden, f"{path.name}: {node.value.id}.{node.attr}")

    # ------------------------------------------------------------------ 2. SHA-256 Direct & Streaming
    def test_sha256_direct_and_streaming_fips_vectors(self) -> None:
        """Verify FIPS 180-4 SHA-256 exactness across direct <=120B and streaming >120B paths."""
        eng = self.verifier.engine
        eng.reset_stats()

        fips_vectors = (
            (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
            (
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
                b"ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
                "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
            ),
            (b"a" * 120, "2f3d335432c70b580af0e8e1b3674a7c020d683aa5f73aaaedfdc55af904c21c"),
            (b"a" * 121, "e9615320128cc7a3d6078e9af05603188e5ccbf0d07d8b735d3df5e8e0c1281f"),
            (b"a" * 200, "c2a908d98f5df987ade41b5fce213067efbcc21ef2240212a41e54b5e7c28ae5"),
            (b"a" * 512, "471be6558b665e4f6dd49f1184814d1491b0315d466beea768c153cc5500c836"),
        )
        for payload, expected_hex in fips_vectors:
            self.assertEqual(eng.sha256(payload).hex(), expected_hex, f"len={len(payload)}")

        st = eng.stats()
        self.assertEqual(st["direct_calls_le_120b"], 5)
        self.assertEqual(st["streaming_calls_gt_120b"], 3)

        # Verify bit-for-bit parity between direct `sha256_bytes` and streaming compression at boundaries
        for boundary_len in (0, 1, 55, 56, 63, 64, 119, 120):
            sample = bytes((i * 37) & 0xFF for i in range(boundary_len))
            direct_d = self.verifier.weights.sha256_bytes(sample)
            stream_d = eng.sha256_streaming(sample)
            self.assertEqual(stream_d, direct_d, f"boundary mismatch at {boundary_len} B")

        # Verify tagged_hash direct (<=56B msg -> <=120B frame) and streaming (>56B msg) routing
        eng.reset_stats()
        self.assertEqual(
            eng.sha256(b"BIP0340/challenge").hex(),
            "7bb52d7a9fef58323eb1bf7a407db382d2f3f2d81bb1224f49fe518f6d48d37c",
        )
        _ = eng.tagged_hash("BIP0340/aux", b"\x00" * 56)
        _ = eng.tagged_hash("BIP0340/challenge", b"\x00" * 57)
        st2 = eng.stats()
        self.assertEqual(st2["tagged_direct_le_56b_msg"], 1)
        self.assertEqual(st2["tagged_streaming_gt_56b_msg"], 1)

    # ------------------------------------------------------------------ 3. Official BIP-340 Vectors
    def test_official_bip340_vectors_all_19_and_long_messages(self) -> None:
        """Verify all 19 official BIP-340 vectors (#0..#18) plus multi-block arbitrary messages."""
        self.assertEqual(len(BIP340_OFFICIAL_VECTORS), 19)
        for idx, sec_h, pub_h, aux_h, msg_h, sig_h, expected, comment in BIP340_OFFICIAL_VECTORS:
            pub = bytes.fromhex(pub_h)
            msg = bytes.fromhex(msg_h)
            sig = bytes.fromhex(sig_h)
            if sec_h:
                sec = bytes.fromhex(sec_h)
                aux = bytes.fromhex(aux_h)
                derived_pub, _ = wst.compute_xonly_pubkey(sec)
                self.assertEqual(derived_pub, pub, f"BIP-340 #{idx} pubkey mismatch ({comment})")
                derived_sig = self.verifier.sign_schnorr(sec, msg, aux=aux)
                self.assertEqual(derived_sig, sig, f"BIP-340 #{idx} signature mismatch ({comment})")

            got = self.verifier.verify_schnorr(pub, sig, msg)
            self.assertEqual(got, expected, f"BIP-340 #{idx} verify mismatch ({comment})")

            if expected:
                # 1-bit flip in signature or message must invalidate verification
                bad_sig = bytes([sig[0] ^ 0x01]) + sig[1:]
                self.assertFalse(self.verifier.verify_schnorr(pub, bad_sig, msg), f"#{idx} bad sig")
                bad_msg = (bytes([msg[0] ^ 0x01]) + msg[1:]) if msg else b"\x00"
                self.assertFalse(self.verifier.verify_schnorr(pub, sig, bad_msg), f"#{idx} bad msg")

        # Additional multi-block arbitrary-length messages (256 B & 512 B -> 384 B & 640 B challenges)
        sec = bytes.fromhex("B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF")
        pub, _ = wst.compute_xonly_pubkey(sec)
        for length in (256, 512):
            long_msg = bytes((i * 131 + 7) & 0xFF for i in range(length))
            sig = self.verifier.sign_schnorr(sec, long_msg, aux=wst.generate_aux_rand())
            self.assertTrue(self.verifier.verify_schnorr(pub, sig, long_msg))
            self.assertFalse(self.verifier.verify_schnorr(pub, sig, long_msg + b"\x00"))

    # ------------------------------------------------------------------ 4. BIP-341 Taproot Parity
    def test_official_bip341_taproot_vectors_and_script_trees(self) -> None:
        """Verify official BIP-341 wallet test vectors, TapLeaf/TapBranch/TapTweak, and key-path sign."""
        for vec in BIP341_OFFICIAL_VECTORS:
            entry = vec["entry"]
            ik = bytes.fromhex(str(vec["internal_pubkey"]))
            scripts = [bytes.fromhex(s) for s in vec["scripts"]]  # type: ignore[arg-type]
            bundle = self.verifier.build_taproot_output(ik, scripts)
            tr = bundle.tweak_result

            self.assertEqual(tr.merkle_root.hex(), str(vec["merkle_root"]), f"BIP-341 #{entry} root")
            if vec["tweak"]:
                self.assertEqual(tr.tweak.hex(), str(vec["tweak"]), f"BIP-341 #{entry} tweak")
            self.assertEqual(tr.output_pubkey.hex(), str(vec["tweaked_pubkey"]), f"BIP-341 #{entry} Q")
            self.assertEqual(tr.script_pubkey, b"\x51\x20" + tr.output_pubkey)
            self.assertEqual(tr.address, str(vec["address"]), f"BIP-341 #{entry} addr")
            hrp, decoded_q = wst.decode_p2tr_address(tr.address)
            self.assertEqual((hrp, decoded_q), ("bc", tr.output_pubkey))

            if vec["control_blocks"]:
                expected_cbs = tuple(bytes.fromhex(cb) for cb in vec["control_blocks"])  # type: ignore[arg-type]
                self.assertEqual(bundle.control_blocks, expected_cbs, f"BIP-341 #{entry} control block")

            for sc, cb in zip(scripts, bundle.control_blocks):
                self.assertTrue(self.verifier.verify_taproot_control_block(tr.output_pubkey, sc, cb))
                # Flipping parity bit in control block must fail verification
                bad_cb = bytes([cb[0] ^ 0x01]) + cb[1:]
                self.assertFalse(self.verifier.verify_taproot_control_block(tr.output_pubkey, sc, bad_cb))
                # Tampering script must fail verification
                self.assertFalse(self.verifier.verify_taproot_control_block(tr.output_pubkey, sc + b"\x51", cb))

        # TapBranch lexicographic symmetry & multi-leaf TapTree control blocks
        sc_a = b"\x51"
        sc_b = b"\x52"
        sc_c = b"\x53\xac"
        sc_d = b"\x20" + bytes(range(32)) + b"\xac"
        la = self.verifier.tapleaf_hash(sc_a)
        lb = self.verifier.tapleaf_hash(sc_b)
        self.assertEqual(self.verifier.tapbranch_hash(la, lb), self.verifier.tapbranch_hash(lb, la))

        # Nested tree hash matches balanced 4-leaf TapTree
        nested_root = self.verifier.taproot_tree_hash([[sc_a, sc_b], [sc_c, sc_d]])
        bundle4 = self.verifier.build_taproot_output(wst.NUMS_POINT, [sc_a, sc_b, sc_c, sc_d])
        self.assertEqual(bundle4.tweak_result.merkle_root, nested_root)
        self.assertEqual(len(bundle4.control_blocks), 4)
        for sc, cb in zip((sc_a, sc_b, sc_c, sc_d), bundle4.control_blocks):
            self.assertEqual(len(cb), 33 + 64)  # 1B version|parity + 32B internal_key + 2x32B Merkle siblings
            self.assertTrue(
                self.verifier.verify_taproot_control_block(bundle4.tweak_result.output_pubkey, sc, cb)
            )

        # End-to-end BIP-341 tweaked key-path Schnorr sign & verify (both odd & even internal P.y)
        for sec_hex in (
            "0000000000000000000000000000000000000000000000000000000000000003",
            "C90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B14E5C9",
        ):
            sec = bytes.fromhex(sec_hex)
            for root in (b"", nested_root):
                tweak_sec, res = self.verifier.taproot_tweak_seckey(sec, root)
                derived_q, _ = wst.compute_xonly_pubkey(tweak_sec)
                self.assertEqual(derived_q, res.output_pubkey)
                sighash = self.verifier.tagged_hash("TapSighash", b"weight-resident-taproot-keypath")
                sig = self.verifier.sign_schnorr(tweak_sec, sighash)
                self.assertTrue(self.verifier.verify_schnorr(res.output_pubkey, sig, sighash))

    # ------------------------------------------------------------------ 5. Qwencoin Bond Covenants & CTV
    def test_qwencoin_bond_covenant_ctv_and_slash_proofs(self) -> None:
        """Verify Qwencoin Graph Stage-1/Stage-2 slashable bonds, BIP-119 CTV, and fraud proofs."""
        for vec in QWENCOIN_BOND_PARITY_VECTORS:
            name = str(vec["name"])
            amount = int(vec["amount"])
            delay = int(vec["delay"])

            sec, pid = self.verifier.keypair_from_seed(name.encode("utf-8"))
            _, own = self.verifier.keypair_from_seed(name.encode("utf-8") + b"/own")
            self.assertEqual(pid.hex(), str(vec["pid"]))
            self.assertEqual(own.hex(), str(vec["own"]))

            spec = wst.BondCovenantSpec(pid=pid, own=own, amount=amount, delay=delay)
            deriv = self.verifier.derive_bond_covenant(spec)
            self.assertEqual(deriv.stage1_spk.hex(), str(vec["s1_spk"]))
            self.assertEqual(deriv.stage2_spk.hex(), str(vec["s2_spk"]))
            self.assertEqual(deriv.stage1_address, str(vec["s1_addr"]))
            self.assertEqual(deriv.stage2_address, str(vec["s2_addr"]))
            self.assertEqual(deriv.stage1_t_burn.hex(), str(vec["s1_t_burn"]))
            self.assertEqual(deriv.stage1_t_unbond.hex(), str(vec["s1_t_unbond"]))
            self.assertEqual(deriv.stage2_t_burn.hex(), str(vec["s2_t_burn"]))

            audit = self.verifier.verify_bond_covenant(spec, deriv.stage1_spk, deriv.stage2_spk)
            self.assertTrue(audit["valid"], f"bond audit failed for {name}: {audit}")
            self.assertTrue(audit["stage1_control_blocks_valid"])
            self.assertTrue(audit["stage2_control_blocks_valid"])
            self.assertTrue(audit["bech32_weight_tables_valid"])

            # Verify BIP-119 CTV commitment accepts exact output and rejects tampered value/script
            burn_spk = wst.burn_op_return_script()
            self.assertTrue(
                self.verifier.verify_ctv_hash(deriv.stage1_t_burn, [(amount - wst.COVENANT_FEE, burn_spk)])
            )
            self.assertFalse(
                self.verifier.verify_ctv_hash(deriv.stage1_t_burn, [(amount - wst.COVENANT_FEE - 1, burn_spk)])
            )

            # Verify qwg/id registration signature parity + tamper rejection
            nonce = b"\x01" * 8
            id_msg = self.verifier.sign_id_registration(sec, spec, name, nonce)
            self.assertEqual(id_msg["sig"], str(vec["id_sig"]))
            self.assertTrue(self.verifier.verify_id_registration(id_msg))
            self.assertFalse(self.verifier.verify_id_registration(dict(id_msg, name="mallory")))

            # Equivocation slash proof: two distinct roots for same epoch -> valid slash!
            r_a = self.verifier.sha256(b"epoch-root-a")
            r_b = self.verifier.sha256(b"epoch-root-b")
            sig_a = self.verifier.sign_schnorr(sec, self.verifier.head_sign_bytes(7, r_a))
            sig_b = self.verifier.sign_schnorr(sec, self.verifier.head_sign_bytes(7, r_b))
            self.assertTrue(self.verifier.verify_equivocation_slash(pid, 7, r_a, sig_a, r_b, sig_b))
            self.assertFalse(self.verifier.verify_equivocation_slash(pid, 7, r_a, sig_a, r_a, sig_a))

            # Hash-lie slash proof: signed y != SHA256(x) -> valid slash; honest y == SHA256(x) -> False!
            x = b"preimage-for-hash-attestation"
            honest_y = self.verifier.sha256(x)
            lie_y = bytes([honest_y[0] ^ 0xFF]) + honest_y[1:]
            honest_sig = self.verifier.sign_schnorr(sec, self.verifier.attest_sign_bytes(x, honest_y))
            lie_sig = self.verifier.sign_schnorr(sec, self.verifier.attest_sign_bytes(x, lie_y))
            self.assertTrue(self.verifier.verify_lie_slash(pid, x, lie_y, lie_sig))
            self.assertFalse(self.verifier.verify_lie_slash(pid, x, honest_y, honest_sig))

    # ------------------------------------------------------------------ 6. --ablate=round Proof
    def test_ablation_round_schedule_feed_and_cli(self) -> None:
        """Prove ablating `sha256.round` (and `schedule`/`feed`) breaks valid BIP-340 verification."""
        for stage in ("round", "schedule", "feed"):
            report = wst.run_ablation_proof(self.shard_path, ablate=stage)
            self.assertTrue(report["proof_passed"], f"ablation={stage} failed: {report}")
            self.assertTrue(report["bip340_v0_intact_verified"])
            self.assertFalse(report["bip340_v0_ablated_verified"])
            self.assertTrue(report["bip340_v18_100b_intact_verified"])
            self.assertFalse(report["bip340_v18_100b_ablated_verified"])
            self.assertTrue(report["challenge_hash_diverged"])
            self.assertTrue(report["taptweak_output_diverged"])
            self.assertTrue(report["ctv_hash_diverged"])

        script = _THIS_DIR / "weight_schnorr_taproot.py"
        # CLI `--ablate=round` proof mode
        p_ab = subprocess.run(
            [sys.executable, "-B", str(script), "--shard", str(self.shard_path), "--ablate=round"],
            cwd=str(_THIS_DIR),
            env=_clean_subproc_env(),
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(p_ab.returncode, 0, msg=p_ab.stderr)
        data = json.loads(p_ab.stdout)
        self.assertTrue(data["proof_passed"])
        self.assertFalse(data["bip340_v0_ablated_verified"])

        # CLI `verify` succeeds intact and fails with `--ablate=round`
        v0 = BIP340_OFFICIAL_VECTORS[0]
        base_args = [
            sys.executable, "-B", str(script), "verify",
            "--shard", str(self.shard_path),
            "--pubkey", v0[2],
            "--sig", v0[5],
            "--msg", v0[4],
        ]
        p_ok = subprocess.run(
            base_args, cwd=str(_THIS_DIR), env=_clean_subproc_env(),
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(p_ok.returncode, 0, msg=p_ok.stderr)
        self.assertTrue(json.loads(p_ok.stdout)["valid"])

        p_fail = subprocess.run(
            base_args + ["--ablate=round"], cwd=str(_THIS_DIR), env=_clean_subproc_env(),
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(p_fail.returncode, 1, msg=p_fail.stdout)
        self.assertFalse(json.loads(p_fail.stdout)["valid"])

    # ------------------------------------------------------------------ 7. OPSEC & Hygiene
    def test_zero_local_paths_secrets_and_pycache(self) -> None:
        """Audit all files in this directory for zero hardcoded paths, secrets, and pycache clutter."""
        path_patterns = (
            re.compile(r"[A-Za-z]:[\\/]+Users[\\/]", re.I),
            re.compile(r"/Users/[A-Za-z0-9._-]+/"),
            re.compile(r"\.gemini[\\/]antigravity[\\/](?:scratch|brain)", re.I),
        )
        secret_patterns = (
            re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
            re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
            re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
            re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
            re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}\b"),
        )
        for p in sorted(_THIS_DIR.rglob("*")):
            self.assertNotEqual(p.name, "__pycache__", f"Unexpected __pycache__ at {p}")
            self.assertNotIn(p.suffix.lower(), (".pyc", ".pyo"), f"Unexpected bytecode at {p}")
            if p.is_file() and p.suffix.lower() in (".py", ".md", ".json", ".txt"):
                txt = p.read_text(encoding="utf-8")
                for rx in path_patterns:
                    self.assertIsNone(rx.search(txt), f"Hardcoded local path in {p.name}")
                for rx in secret_patterns:
                    self.assertIsNone(rx.search(txt), f"Secret token pattern in {p.name}")


def _parse_optional_shard(argv: list[str]) -> list[str]:
    """Allow optional `--shard <path>` alongside standard unittest flags."""
    remaining: list[str] = []
    i = 0
    while i < len(argv):
        if argv[i] == "--shard" and i + 1 < len(argv):
            os.environ["QWENCOIN_CIRCUITS_SHARD"] = argv[i + 1]
            i += 2
        elif argv[i].startswith("--shard="):
            os.environ["QWENCOIN_CIRCUITS_SHARD"] = argv[i].split("=", 1)[1]
            i += 1
        else:
            remaining.append(argv[i])
            i += 1
    return remaining


if __name__ == "__main__":
    clean_argv = [sys.argv[0]] + _parse_optional_shard(sys.argv[1:])
    unittest.main(argv=clean_argv, verbosity=2)
