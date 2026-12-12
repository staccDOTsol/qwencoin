"""Comprehensive unit, adversarial, and REAL C++ `qwencoind v29.4.0 -regtest` tests for
Family #6 `work_escrow` (Profile 1 & Profile 2), v2 Verifier `Bond` (`rule_equiv`, `delay >= 576`),
and 1-round `OP_CHECKSIGADD` Taproot Spillman Channel in `sdk/qwfork/covenants.py`.

Run with:
    python3 -m unittest tests/test_sdk_work_escrow.py -v
    python3 -m unittest tests/test_sdk_work_escrow.py -v
"""
from __future__ import annotations

import ast
import base64
import copy
import hashlib
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parents[1]
SDK_DIR = ROOT / "sdk"
if str(SDK_DIR) not in sys.path:
    sys.path.insert(0, str(SDK_DIR))

from qwfork import covenants as C  # noqa: E402

QWENCOIND_BIN = Path(os.environ.get("QWENCOIND_BIN") or shutil.which("qwencoind") or ROOT / "dist" / "qwencoind").expanduser()


# ------------------------------------------------------------------ Test-Only Crypto & Tx Helpers
def _test_keypair(label: bytes) -> Tuple[bytes, str]:
    sec = hashlib.sha256(b"qwm-work-escrow-test-key:" + label).digest()
    d = int.from_bytes(sec, "big") % C._SECP_N
    assert 1 <= d < C._SECP_N
    pt = C._pmul(d, C._SECP_G)
    assert pt is not None
    return sec, pt[0].to_bytes(32, "big").hex()


def _test_bip340_sign(sec: bytes, msg: bytes, aux: bytes = b"\x00" * 32) -> bytes:
    d0 = int.from_bytes(sec, "big")
    pt = C._pmul(d0, C._SECP_G)
    assert pt is not None
    d = d0 if (pt[1] & 1) == 0 else C._SECP_N - d0
    pub = pt[0].to_bytes(32, "big")
    t = (d ^ int.from_bytes(C.tagged_hash("BIP0340/aux", aux), "big")).to_bytes(32, "big")
    k0 = int.from_bytes(C.tagged_hash("BIP0340/nonce", t + pub + msg), "big") % C._SECP_N
    assert k0 != 0
    R = C._pmul(k0, C._SECP_G)
    assert R is not None
    k = k0 if (R[1] & 1) == 0 else C._SECP_N - k0
    rx = R[0].to_bytes(32, "big")
    e = int.from_bytes(C.tagged_hash("BIP0340/challenge", rx + pub + msg), "big") % C._SECP_N
    s = (k + e * d) % C._SECP_N
    return rx + s.to_bytes(32, "big")


def _bip341_keypath_sighash(
    *,
    inputs: Sequence[Dict[str, Any]],
    outputs: Sequence[Tuple[bytes, int]],
    input_index: int,
    locktime: int = 0,
    version: int = 2,
) -> bytes:
    ver_b = struct.pack("<i", int(version))
    lt_b = struct.pack("<I", int(locktime) & 0xFFFFFFFF)
    outpoints = b"".join(bytes.fromhex(i["txid"])[::-1] + struct.pack("<I", int(i["vout"])) for i in inputs)
    amounts = b"".join(struct.pack("<Q", int(i["value"])) for i in inputs)
    spks_ser = b"".join(
        C.varint(len(sp)) + sp
        for sp in (bytes.fromhex(i["script_pubkey"]) if isinstance(i["script_pubkey"], str) else bytes(i["script_pubkey"]) for i in inputs)
    )
    seqs = b"".join(struct.pack("<I", int(i["sequence"]) & 0xFFFFFFFF) for i in inputs)
    outs_ser = b"".join(struct.pack("<Q", int(val)) + C.varint(len(spk)) + spk for spk, val in outputs)
    sigmsg = (
        b"\x00\x00"  # epoch=0, SIGHASH_DEFAULT=0
        + ver_b
        + lt_b
        + C.sha256(outpoints)
        + C.sha256(amounts)
        + C.sha256(spks_ser)
        + C.sha256(seqs)
        + C.sha256(outs_ser)
        + b"\x00"  # spend_type=0x00 (key-path, no annex)
        + struct.pack("<I", int(input_index))
    )
    return C.tagged_hash("TapSighash", sigmsg)


def _serialize_segwit_tx(
    inputs: Sequence[Dict[str, Any]],
    outputs: Sequence[Tuple[bytes, int]],
    witnesses: Sequence[Sequence[bytes]],
    *,
    version: int = 2,
    locktime: int = 0,
) -> Tuple[str, str]:
    ver_b = struct.pack("<i", int(version))
    lt_b = struct.pack("<I", int(locktime) & 0xFFFFFFFF)
    tx_ins = C.varint(len(inputs)) + b"".join(
        bytes.fromhex(i["txid"])[::-1]
        + struct.pack("<I", int(i["vout"]))
        + b"\x00"  # empty scriptSig (native SegWit / Taproot)
        + struct.pack("<I", int(i["sequence"]) & 0xFFFFFFFF)
        for i in inputs
    )
    tx_outs = C.varint(len(outputs)) + b"".join(
        struct.pack("<Q", int(val)) + C.varint(len(spk)) + spk for spk, val in outputs
    )
    legacy = ver_b + tx_ins + tx_outs + lt_b
    txid = C.sha256d(legacy)[::-1].hex()
    wit_ser = b"".join(
        C.varint(len(stack)) + b"".join(C.varint(len(item)) + item for item in stack)
        for stack in witnesses
    )
    raw = ver_b + b"\x00\x01" + tx_ins + tx_outs + wit_ser + lt_b
    return txid, raw.hex()


def _sample_rules(
    *,
    inquisition: Optional[List[str]] = None,
    activation_height: int = 1,
    taproot: bool = True,
    disabled_opcodes: Optional[List[str]] = None,
) -> Dict[str, Any]:
    rules: Dict[str, Any] = {
        "sdk_version": 2,
        "taproot": taproot,
        "opcodes": {
            "activation_height": activation_height,
            "inquisition": list(C.DEFAULT_INQUISITION_OPCODES) if inquisition is None else list(inquisition),
            "op_success_slots": [],
        },
    }
    if disabled_opcodes:
        rules["disabled_opcodes"] = list(disabled_opcodes)
    return rules


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _RPCError(RuntimeError):
    def __init__(self, code: int, message: str):
        super().__init__(f"RPC error {code}: {message}")
        self.code = code
        self.message = message


class _RegtestNode:
    """Minimal stdlib-only disposable `qwencoind v29.4.0 -regtest` harness with guaranteed cleanup."""

    def __init__(self, bin_path: Path):
        self.bin_path = bin_path
        self.tmpdir = Path(tempfile.mkdtemp(prefix="qwm_work_escrow_regtest_"))
        self.rpc_port = _free_port()
        self.p2p_port = _free_port()
        self.cookie = self.tmpdir / "cookie"
        self.proc: Optional[subprocess.Popen[bytes]] = None
        self._logf = None
        self.mine_addr: str = ""

    def start(self) -> None:
        cmd = [
            str(self.bin_path),
            "-noconf", "-nosettings", "-chain=regtest", "-server=1",
            "-listen=0", "-connect=0", "-discover=0", "-dns=0", "-dnsseed=0",
            "-fixedseeds=0", "-natpmp=0", "-i2pacceptincoming=0",
            "-persistmempool=0", "-fallbackfee=0.0001", "-txindex=1",
            "-keypool=4", "-maxtxfee=1.0",
            "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1",
            f"-rpcport={self.rpc_port}", f"-port={self.p2p_port}",
            f"-datadir={self.tmpdir}", f"-rpccookiefile={self.cookie}",
        ]
        self._logf = open(self.tmpdir / "daemon.log", "wb")
        self.proc = subprocess.Popen(cmd, stdout=self._logf, stderr=subprocess.STDOUT)
        for _ in range(100):
            if self.proc.poll() is not None:
                log_tail = (self.tmpdir / "daemon.log").read_text("utf-8", "replace")[-800:]
                raise RuntimeError(f"qwencoind exited early ({self.proc.returncode}): {log_tail}")
            if self.cookie.is_file():
                try:
                    self.rpc("getblockcount")
                    break
                except Exception:
                    pass
            time.sleep(0.1)
        else:
            raise TimeoutError("qwencoind did not become RPC ready in 10s")

        self.rpc("createwallet", ["qwmtest"])
        self.mine_addr = self.rpc("getnewaddress", ["", "bech32m"])
        self.mine(105)

    def rpc(self, method: str, params: Sequence[Any] = ()) -> Any:
        auth = base64.b64encode(self.cookie.read_bytes().strip()).decode("ascii")
        payload = json.dumps({"jsonrpc": "1.0", "id": "qwm", "method": method, "params": list(params)}).encode("utf-8")
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.rpc_port}/",
            data=payload,
            headers={"Authorization": f"Basic {auth}", "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            try:
                raw = e.read().decode("utf-8", "replace")
            finally:
                e.close()
            try:
                err = json.loads(raw).get("error") or {}
                raise _RPCError(int(err.get("code", e.code)), str(err.get("message", raw))) from None
            except json.JSONDecodeError:
                raise _RPCError(e.code, raw) from None
        if body.get("error"):
            err = body["error"]
            raise _RPCError(int(err.get("code", -1)), str(err.get("message", err)))
        return body.get("result")

    def mine(self, n: int = 1) -> List[str]:
        return list(self.rpc("generatetoaddress", [int(n), self.mine_addr]))

    def fund_address(self, addr: str, sats: int, expected_spk_hex: str) -> Dict[str, Any]:
        txid = self.rpc("sendtoaddress", [addr, C.sats_to_btc_str(sats)])
        tx = self.rpc("getrawtransaction", [txid, True])
        vout = next(o["n"] for o in tx["vout"] if o["scriptPubKey"]["hex"] == expected_spk_hex)
        return {"txid": txid, "vout": int(vout), "value": int(sats), "script_pubkey": expected_spk_hex}

    def test_accept(self, raw_hex: str) -> Tuple[bool, str]:
        res = self.rpc("testmempoolaccept", [[raw_hex]])[0]
        return bool(res.get("allowed")), str(res.get("reject-reason", ""))

    def send_tx(self, raw_hex: str, maxburnamount: Optional[str] = None) -> str:
        if maxburnamount is None:
            return str(self.rpc("sendrawtransaction", [raw_hex, 0]))
        return str(self.rpc("sendrawtransaction", [raw_hex, 0, maxburnamount]))

    def stop(self) -> None:
        try:
            if self.proc is not None and self.proc.poll() is None:
                try:
                    self.rpc("stop")
                except Exception:
                    pass
                try:
                    self.proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    self.proc.terminate()
                    try:
                        self.proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        self.proc.kill()
                        self.proc.wait(timeout=5)
        finally:
            if self._logf is not None:
                try:
                    self._logf.close()
                except Exception:
                    pass
                self._logf = None
            shutil.rmtree(self.tmpdir, ignore_errors=True)


# ------------------------------------------------------------------ 1. Stdlib Purity & Catalog
class TestWorkEscrowStdlibAndCatalog(unittest.TestCase):
    def test_covenants_ast_stdlib_only(self):
        stdlib = sys.stdlib_module_names
        path = SDK_DIR / "qwfork" / "covenants.py"
        tree = ast.parse(path.read_text(), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertIn(alias.name.split(".")[0], stdlib, f"non-stdlib import {alias.name!r}")
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0:
                    self.assertIn((node.module or "").split(".")[0], stdlib, f"non-stdlib import {node.module!r}")

    def test_isolated_import_and_family6_catalog(self):
        code = (
            f"import sys\n"
            f"sys.path.insert(0, {str(SDK_DIR)!r})\n"
            "from qwfork import covenants as C\n"
            "assert len(C.COVENANT_FAMILIES) == 6\n"
            "assert C.COVENANT_FAMILIES[-1] == 'work_escrow'\n"
            "assert len(C.list_covenants()) == 6\n"
            "exports = (\n"
            "  'WORK_ESCROW_ANCHOR_SATS', 'WORK_ESCROW_FEE_1', 'WORK_ESCROW_FEE_3',\n"
            "  'WORK_ESCROW_MIN_V_SATS', 'MIN_VERIFIER_BOND_DELAY', 'SPILLMAN_DUST_FLOOR_SATS',\n"
            "  'TAG_QWM_CLAIM', 'TAG_QWM_RULE', 'TAG_QWM_JOB',\n"
            "  'compute_job_id', 'work_claim_msg', 'work_rule_msg',\n"
            "  'compile_work_escrow_mech', 'compile_work_escrow_dispute', 'compile_work_escrow',\n"
            "  'compile_verifier_bond', 'verify_verifier_bond_admission', 'verify_committee_bond_admission',\n"
            "  'compile_spillman_channel', 'build_spillman_state_tx', 'verify_spillman_channel',\n"
            ")\n"
            "assert all(hasattr(C, n) for n in exports)\n"
        )
        res = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stderr)


# ------------------------------------------------------------------ 2. Profile 1: work_escrow_mech
class TestWorkEscrowProfile1Mech(unittest.TestCase):
    def setUp(self):
        self.sec_b, self.pub_b = _test_keypair(b"p1-buyer")
        self.sec_s, self.pub_s = _test_keypair(b"p1-seller")
        _, self.pub_evil = _test_keypair(b"p1-evil")
        self.preimage = hashlib.sha256(b"zkcp-secret-key").digest()
        self.expected_hash = hashlib.sha256(self.preimage).hexdigest()
        self.btc_rules = _sample_rules(inquisition=[])  # standard Taproot ONLY (no Inquisition)
        self.qwen_rules = _sample_rules()

    def test_valid_scopes_btc_and_qwen_compatibility(self):
        for scope in ("htlc", "preimage_bounty", "zkcp"):
            kwargs = {"zkcp_proof_hash": "ab" * 32} if scope == "zkcp" else {}
            cov = C.compile_covenant(
                "work_escrow",
                {
                    "profile": "work_escrow_mech",
                    "buyer_xonly": self.pub_b,
                    "seller_xonly": self.pub_s,
                    "expected_hash": self.expected_hash,
                    "amount_sats": 50_000,
                    "scope_kind": scope,
                    "t_deliver": 72,
                    **kwargs,
                },
                fork_rules=self.btc_rules,
            )
            self.assertEqual(cov["family"], "work_escrow")
            self.assertEqual(cov["profile"], "work_escrow_mech")
            self.assertEqual(cov["scope_kind"], scope)
            self.assertTrue(cov["zero_arbiter"])
            self.assertFalse(cov["operator_key_present"])
            self.assertTrue(cov["unsigned_only"])
            # Exact Tapscript bytes match spec Section 5.1
            want_l0 = (
                bytes([C.OP_SIZE]) + C.encode_script_num(32) + bytes([C.OP_EQUALVERIFY, C.OP_SHA256])
                + C.push_bytes(bytes.fromhex(self.expected_hash)) + bytes([C.OP_EQUALVERIFY])
                + C.push_bytes(bytes.fromhex(self.pub_s)) + bytes([C.OP_CHECKSIG])
            )
            want_l1 = C.encode_script_num(72) + bytes([C.OP_CHECKSEQUENCEVERIFY, C.OP_DROP]) + C.push_bytes(bytes.fromhex(self.pub_b)) + bytes([C.OP_CHECKSIG])
            self.assertEqual(cov["leaves"][0]["script_hex"], want_l0.hex())
            self.assertEqual(cov["leaves"][1]["script_hex"], want_l1.hex())
            self.assertTrue(C.verify_covenant(cov, fork_rules=self.btc_rules)["ok"])
            self.assertTrue(C.verify_covenant(cov, fork_rules=self.qwen_rules)["ok"])

    def test_rejects_unverified_encrypted_deliverables_and_bad_params(self):
        for bad_scope in ("encrypted_deliverable", "ciphertext", "general", "work", "", None):
            with self.assertRaisesRegex(C.CovenantError, "Profile 1"):
                C.compile_work_escrow_mech(
                    buyer_xonly=self.pub_b,
                    seller_xonly=self.pub_s,
                    expected_hash=self.expected_hash,
                    amount_sats=50_000,
                    scope_kind=bad_scope,
                )
        # Same buyer & seller rejected
        with self.assertRaises(C.CovenantError):
            C.compile_work_escrow_mech(
                buyer_xonly=self.pub_b, seller_xonly=self.pub_b,
                expected_hash=self.expected_hash, amount_sats=50_000, scope_kind="htlc",
            )
        # Dust / bool / operator key rejected
        with self.assertRaises(C.CovenantError):
            C.compile_work_escrow_mech(
                buyer_xonly=self.pub_b, seller_xonly=self.pub_s,
                expected_hash=self.expected_hash, amount_sats=329, scope_kind="htlc",
            )
        with self.assertRaises(C.CovenantError):
            C.compile_work_escrow_mech(
                buyer_xonly=self.pub_b, seller_xonly=self.pub_s,
                expected_hash=self.expected_hash, amount_sats=True, scope_kind="htlc",
            )
        with self.assertRaisesRegex(C.CovenantError, "operator"):
            C.compile_work_escrow_mech(
                buyer_xonly=self.pub_b, seller_xonly=self.pub_s,
                expected_hash=self.expected_hash, amount_sats=50_000, scope_kind="htlc",
                operator_key=self.pub_evil,
            )
        # Non-Taproot fork rejected
        no_tr = _sample_rules(inquisition=[], taproot=False)
        with self.assertRaises(C.IncompatibleForkError):
            C.compile_work_escrow_mech(
                buyer_xonly=self.pub_b, seller_xonly=self.pub_s,
                expected_hash=self.expected_hash, amount_sats=50_000, scope_kind="htlc",
                fork_rules=no_tr,
            )

    def test_adversarial_hidden_backdoor_leaf_and_tamper_rejected(self):
        cov = C.compile_work_escrow_mech(
            buyer_xonly=self.pub_b, seller_xonly=self.pub_s,
            expected_hash=self.expected_hash, amount_sats=50_000, scope_kind="zkcp",
        )
        evil_script = C.push_bytes(bytes.fromhex(self.pub_evil)) + bytes([C.OP_CHECKSIG])
        leaves_3 = [
            {"name": lf["name"], "role": lf["role"], "script": bytes.fromhex(lf["script_hex"])}
            for lf in cov["leaves"]
        ] + [{"name": "evil", "role": "steal", "script": evil_script}]
        evil_tree = C.build_taproot_tree(bytes.fromhex(cov["internal_xonly"]), leaves_3, hrp="bc")
        # Hidden 3rd leaf stripped from list
        stripped = copy.deepcopy(cov)
        for k in ("output_xonly", "output_parity", "tweak", "merkle_root", "script_pubkey", "address"):
            stripped[k] = evil_tree[k]
        stripped["leaves"] = evil_tree["leaves"][:2]
        stripped["leaf0_mech_claim"] = stripped["leaves"][0]
        stripped["leaf1_timeout_refund"] = stripped["leaves"][1]
        stripped["commitment_hash"] = C.canonical_hash({k: v for k, v in stripped.items() if k != "commitment_hash"})
        vr = C.verify_covenant(stripped)
        self.assertFalse(vr["ok"])
        self.assertTrue(any("taproot_tree" in e for e in vr["errors"]))


# ------------------------------------------------------------------ 3. Profile 2: work_escrow_dispute
class TestWorkEscrowProfile2Dispute(unittest.TestCase):
    def setUp(self):
        _, self.pub_b = _test_keypair(b"p2-buyer")
        _, self.pub_s = _test_keypair(b"p2-seller")
        _, self.pub_evil = _test_keypair(b"p2-evil")
        self.verifiers = [_test_keypair(f"p2-v{i}".encode())[1] for i in range(5)]
        self.spec_hash = hashlib.sha256(b"job-spec-v1").hexdigest()
        self.salt = hashlib.sha256(b"job-salt-v1").hexdigest()
        self.full_rules = _sample_rules()

    def _default_params(self, n: int = 3, t: int = 2, arb_fee: int = 2000) -> Dict[str, Any]:
        return {
            "buyer_xonly": self.pub_b,
            "seller_xonly": self.pub_s,
            "spec_hash": self.spec_hash,
            "salt": self.salt,
            "value_sats": 50_000,
            "seller_bond_sats": 10_000,
            "buyer_bond_sats": 10_000,
            "arb_fee_sats": arb_fee,
            "verifier_xonlys": self.verifiers[:n],
            "threshold": t,
        }

    def test_profile2_2of3_and_3of5_exact_satoshis_and_absent_zero_payout(self):
        # 2-of-3 -> 3 + 3 + 1 = 7 Stage-3 leaves
        cov = C.compile_covenant("work_escrow", self._default_params(3, 2, 2000), fork_rules=self.full_rules)
        self.assertEqual(cov["family"], "work_escrow")
        self.assertEqual(cov["profile"], "work_escrow_dispute")
        self.assertEqual(cov["anchor_sats"], 330)
        self.assertEqual(cov["fee_1"], 1000)
        self.assertEqual(cov["fee_3"], 1500)
        self.assertEqual(cov["min_verifier_bond_delay"], 576)
        self.assertEqual(cov["conservation_drift_sats"], 0)
        self.assertEqual(cov["v1_funded_sats"], 60_000)
        self.assertEqual(cov["s_net_sats"], 8_670)
        self.assertEqual(cov["v2_claimed_sats"], 58_670)
        self.assertEqual(cov["v3_dispute_sats"], 68_670)
        self.assertEqual(len(cov["stage3"]["leaves"]), 7)
        self.assertTrue(C.verify_covenant(cov, fork_rules=self.full_rules)["ok"])

        # Exact job_id commitment
        want_jid = hashlib.sha256(
            b"qwm/job/v1"
            + bytes.fromhex(self.pub_b)
            + bytes.fromhex(self.pub_s)
            + bytes.fromhex(self.spec_hash)
            + bytes.fromhex(self.salt)
        ).hexdigest()
        self.assertEqual(cov["job_id"], want_jid)

        # Verify absent non-signer receives 0 sats in every Stage 3 signer-subset leaf!
        v_spks = [vp["script_pubkey"] for vp in cov["verifier_payout_outputs"]]
        for lf in cov["stage3"]["leaves"]:
            if lf["name"] == "escape":
                continue
            self.assertEqual(lf["absent_payout_sats"], 0)
            out_spks = [o["script_pubkey"] for o in lf["outputs_spec"]]
            for absent_i in lf["absent_indices"]:
                self.assertNotIn(v_spks[absent_i], out_spks)
            for active_i in lf["signer_indices"]:
                self.assertIn(v_spks[active_i], out_spks)
            # 0-sat conservation check
            self.assertEqual(sum(o["sats"] for o in lf["outputs_spec"]) + 1500, cov["v3_dispute_sats"])

        # Verify maxburnamount metadata on all burn templates
        self.assertEqual(cov["tx_templates"]["TX_TIMEOUT_REFUND"]["maxburnamount_sats"], 9_000)
        self.assertEqual(cov["tx_templates"]["TX_TIMEOUT_REFUND"]["maxburnamount_btc"], "0.00009000")
        self.assertEqual(cov["tx_templates"]["TX_SELLER_WINS"]["0_1"]["maxburnamount_sats"], 5_500)
        self.assertEqual(cov["tx_templates"]["TX_SELLER_WINS"]["0_1"]["maxburnamount_btc"], "0.00005500")
        self.assertEqual(cov["tx_templates"]["TX_BUYER_WINS"]["0_1"]["maxburnamount_sats"], 5_170)
        self.assertEqual(cov["tx_templates"]["TX_BUYER_WINS"]["0_1"]["maxburnamount_btc"], "0.00005170")
        self.assertEqual(cov["tx_templates"]["TX_ESCAPE"]["maxburnamount_sats"], 50_000)
        self.assertEqual(cov["tx_templates"]["TX_ESCAPE"]["maxburnamount_btc"], "0.00050000")

        # 3-of-5 -> 10 + 10 + 1 = 21 Stage-3 leaves
        cov5 = C.compile_work_escrow_dispute(**self._default_params(5, 3, 3000), fork_rules=self.full_rules)
        self.assertEqual(len(cov5["stage3"]["leaves"]), 21)
        self.assertEqual(cov5["signer_fee_sats"], 1000)
        self.assertTrue(C.verify_covenant(cov5, fork_rules=self.full_rules)["ok"])

    def test_rejects_collateral_floor_fee_opcode_and_tamper_attacks(self):
        # V < 10_000 rejected
        p = self._default_params()
        p["value_sats"] = 9_999
        with self.assertRaisesRegex(C.CovenantError, "value_sats"):
            C.compile_work_escrow_dispute(**p)

        # B_s < F_arb + fee_1 + A + fee_3 + 1000 = 5830 rejected
        p = self._default_params()
        p["seller_bond_sats"] = 5829
        with self.assertRaisesRegex(C.CovenantError, "seller_bond_sats"):
            C.compile_work_escrow_dispute(**p)
        p["seller_bond_sats"] = 5830  # exact floor passes!
        self.assertTrue(C.verify_covenant(C.compile_work_escrow_dispute(**p))["ok"])

        # B_b < F_arb + fee_1 + fee_3 + 1000 = 5500 rejected
        p = self._default_params()
        p["buyer_bond_sats"] = 5499
        with self.assertRaisesRegex(C.CovenantError, "buyer_bond_sats"):
            C.compile_work_escrow_dispute(**p)
        p["buyer_bond_sats"] = 5500  # exact floor passes!
        self.assertTrue(C.verify_covenant(C.compile_work_escrow_dispute(**p))["ok"])

        # F_arb not divisible by t or f_signer < 330 rejected
        p = self._default_params()
        p["arb_fee_sats"] = 2001
        with self.assertRaises(C.CovenantError):
            C.compile_work_escrow_dispute(**p)
        p["arb_fee_sats"] = 658  # 329 per signer < 330 dust
        with self.assertRaises(C.CovenantError):
            C.compile_work_escrow_dispute(**p)

        # Altered A, fee_1, fee_3 rejected (prevents miner-bribe burn diversion)
        for k, bad_v in (("anchor_sats", 546), ("fee_1", 5000), ("fee_3", 5000)):
            p = self._default_params()
            p[k] = bad_v
            with self.assertRaises(C.CovenantError):
                C.compile_work_escrow_dispute(**p)

        # Duplicate verifiers or buyer/seller in committee rejected
        p = self._default_params()
        p["verifier_xonlys"] = [self.verifiers[0], self.verifiers[0], self.verifiers[1]]
        with self.assertRaises(C.CovenantError):
            C.compile_work_escrow_dispute(**p)
        p["verifier_xonlys"] = [self.pub_b, self.verifiers[1], self.verifiers[2]]
        with self.assertRaises(C.CovenantError):
            C.compile_work_escrow_dispute(**p)

        # Disabled Inquisition opcodes rejected
        for ops in (["OP_CTV", "OP_CAT"], ["OP_CSFS", "OP_CAT"], ["OP_CSFS", "OP_CTV"], []):
            with self.assertRaises(C.IncompatibleForkError):
                C.compile_work_escrow_dispute(**self._default_params(), fork_rules=_sample_rules(inquisition=ops))
        with self.assertRaises(C.IncompatibleForkError):
            C.compile_work_escrow_dispute(**self._default_params(), fork_rules=_sample_rules(activation_height=100), height=1)

        # Adversarial: tamper Stage-3 payout by 1 sat (redirect to attacker) + rebuild full Taproot tree & commitment_hash
        cov = C.compile_work_escrow_dispute(**self._default_params())
        forged = copy.deepcopy(cov)
        s3_leaves = []
        evil_spk = b"\x51\x20" + bytes.fromhex(self.pub_evil)
        for lf in forged["stage3"]["leaves"]:
            cur = copy.deepcopy(lf)
            if cur["name"] == "seller_wins_0_1":
                cur["outputs_spec"][0]["script_pubkey"] = evil_spk.hex()
                outs = [(bytes.fromhex(o["script_pubkey"]), int(o["sats"])) for o in cur["outputs_spec"]]
                new_ctv = C.compute_ctv_hash(outputs=outs, sequences=[1], input_index=0)
                cur["ctv_hash"] = new_ctv.hex()
                pks = [bytes.fromhex(x) for x in cur["signer_xonlys"]]
                cur["script"] = C._leaf_work_subset_rule(bytes.fromhex(cur["ruling_msg"]), pks, new_ctv)
            else:
                cur["script"] = bytes.fromhex(cur["script_hex"])
            s3_leaves.append({k: v for k, v in cur.items() if k not in ("script_hex", "leaf_hash", "control_block_hex")})
        new_s3 = C.build_taproot_tree(bytes.fromhex(forged["internal_xonly"]), s3_leaves, hrp="bc")
        new_s3.update({"stage": 3, "utxo_name": "U_DISPUTE", "value_sats": forged["v3_dispute_sats"], "key_path_spendable": True})
        forged["stage3"] = new_s3
        forged["commitment_hash"] = C.canonical_hash({k: v for k, v in forged.items() if k != "commitment_hash"})
        vr = C.verify_covenant(forged)
        self.assertFalse(vr["ok"])
        self.assertTrue(any("stage3_subset_scripts_and_ctv" in e for e in vr["errors"]))

        # Adversarial: hidden backdoor leaf in Stage 2 rejected
        evil_sc = C.push_bytes(bytes.fromhex(self.pub_evil)) + bytes([C.OP_CHECKSIG])
        s2_3 = C.build_taproot_tree(
            bytes.fromhex(cov["internal_xonly"]),
            [{"name": lf["name"], "role": lf["role"], "script": bytes.fromhex(lf["script_hex"])} for lf in cov["stage2"]["leaves"]]
            + [{"name": "backdoor", "role": "steal", "script": evil_sc}],
            hrp="bc",
        )
        forged_s2 = copy.deepcopy(cov)
        forged_s2["stage2"] = {**s2_3, "leaves": s2_3["leaves"][:2], "stage": 2, "utxo_name": "U_CLAIMED", "value_sats": cov["v2_claimed_sats"]}
        forged_s2["commitment_hash"] = C.canonical_hash({k: v for k, v in forged_s2.items() if k != "commitment_hash"})
        vr_s2 = C.verify_covenant(forged_s2)
        self.assertFalse(vr_s2["ok"])
        self.assertTrue(any("stage2_taproot_tree" in e for e in vr_s2["errors"]))

        # Adversarial: spoofing required_opcodes=[] or tampering maxburnamount_btc rejected
        spoof_ops = copy.deepcopy(cov)
        spoof_ops["required_opcodes"] = []
        spoof_ops["commitment_hash"] = C.canonical_hash({k: v for k, v in spoof_ops.items() if k != "commitment_hash"})
        vr_ops = C.verify_covenant(spoof_ops)
        self.assertFalse(vr_ops["ok"])
        self.assertTrue(any("dispute_required_opcodes" in e for e in vr_ops["errors"]))

        bad_burn = copy.deepcopy(cov)
        bad_burn["tx_templates"]["TX_ESCAPE"]["maxburnamount_btc"] = "0.00000001"
        bad_burn["commitment_hash"] = C.canonical_hash({k: v for k, v in bad_burn.items() if k != "commitment_hash"})
        vr_burn = C.verify_covenant(bad_burn)
        self.assertFalse(vr_burn["ok"])
        self.assertTrue(any("stage3_subset_scripts_and_ctv" in e for e in vr_burn["errors"]))

        # Adversarial: spoofing outputs_spec SPK without changing CTV or script_hex must be rejected!
        bad_meta = copy.deepcopy(cov)
        bad_meta["tx_templates"]["TX_CHALLENGE"]["outputs"][1]["script_pubkey"] = "5120" + self.pub_evil
        bad_meta["commitment_hash"] = C.canonical_hash({k: v for k, v in bad_meta.items() if k != "commitment_hash"})
        vr_meta = C.verify_covenant(bad_meta)
        self.assertFalse(vr_meta["ok"])
        self.assertTrue(any("stage2_scripts_and_ctv" in e for e in vr_meta["errors"]))

        # Adversarial (#78 Defect 2): extra spoofed keys / non-dict maps / metadata tampering in tx_templates rejected
        for mutate_fn in (
            lambda d: d["tx_templates"]["TX_SELLER_WINS"].__setitem__("evil_subset", {"leaf_name": "evil", "outputs": [{"role": "steal", "sats": 999_999}]}),
            lambda d: d["tx_templates"]["TX_BUYER_WINS"].__setitem__("evil_subset", {"leaf_name": "evil", "outputs": [{"role": "steal", "sats": 999_999}]}),
            lambda d: d["tx_templates"].__setitem__("TX_EVIL_BACKDOOR", {"outputs": [{"role": "steal", "sats": 999_999}]}),
            lambda d: d["tx_templates"]["TX_SELLER_WINS"]["0_1"].__setitem__("evil_extra", True),
            lambda d: d["tx_templates"]["TX_CLAIM"].__setitem__("evil_extra", True),
            lambda d: d["tx_templates"].__setitem__("TX_SELLER_WINS", ["not_a_dict"]),
        ):
            spoof_tpl = copy.deepcopy(cov)
            mutate_fn(spoof_tpl)
            spoof_tpl["commitment_hash"] = C.canonical_hash({k: v for k, v in spoof_tpl.items() if k != "commitment_hash"})
            vr_tpl = C.verify_covenant(spoof_tpl)
            self.assertFalse(vr_tpl["ok"])
            self.assertTrue(any("exact_tx_template_keys" in e for e in vr_tpl["errors"]))

        bad_seq_tpl = copy.deepcopy(cov)
        bad_seq_tpl["tx_templates"]["TX_SELLER_WINS"]["0_1"]["sequences"] = [999]
        bad_seq_tpl["commitment_hash"] = C.canonical_hash({k: v for k, v in bad_seq_tpl.items() if k != "commitment_hash"})
        vr_seq = C.verify_covenant(bad_seq_tpl)
        self.assertFalse(vr_seq["ok"])
        self.assertTrue(any("stage3_subset_scripts_and_ctv" in e for e in vr_seq["errors"]))


# ------------------------------------------------------------------ 4. v2 Verifier Bond & Admission Gate
class TestVerifierBondV2AndAdmission(unittest.TestCase):
    def setUp(self):
        self.sec_v0, self.pub_v0 = _test_keypair(b"vb-v0")
        self.sec_v1, self.pub_v1 = _test_keypair(b"vb-v1")
        self.sec_v2, self.pub_v2 = _test_keypair(b"vb-v2")
        _, self.pub_b = _test_keypair(b"vb-buyer")
        _, self.pub_s = _test_keypair(b"vb-seller")
        _, self.pub_evil = _test_keypair(b"vb-evil")
        self.full_rules = _sample_rules()

    def test_v2_verifier_bond_structure_rule_equiv_and_v1_compat(self):
        v1 = C.compile_bond(pid_xonly=self.pub_v0, amount_sats=200_000, delay_blocks=144, fork_rules=self.full_rules)
        self.assertEqual([lf["name"] for lf in v1["leaves"]], ["unbond", "equiv", "lie"])
        self.assertTrue(C.verify_covenant(v1, fork_rules=self.full_rules)["ok"])

        v2 = C.compile_covenant(
            "verifier_bond",
            {"pid_xonly": self.pub_v0, "amount_sats": 250_000, "delay_blocks": 576},
            fork_rules=self.full_rules,
        )
        self.assertEqual(v2["family"], "bonds_and_vouches")
        self.assertEqual(v2["kind"], "verifier_bond")
        self.assertEqual(v2["bond_version"], 2)
        self.assertTrue(v2["has_rule_equiv"])
        self.assertEqual([lf["name"] for lf in v2["leaves"]], ["unbond", "equiv", "lie", "rule_equiv"])
        self.assertEqual([lf["name"] for lf in v2["stage2"]["leaves"]], ["withdraw", "equiv", "lie", "rule_equiv"])
        self.assertEqual(v2["burn_policy"]["maxburnamount_sats"], 249_000)
        self.assertEqual(v2["burn_policy"]["maxburnamount_btc"], "0.00249000")
        self.assertEqual(v2["burn_policy"]["stage2_maxburnamount_sats"], 248_000)
        self.assertEqual(v2["burn_policy"]["stage2_maxburnamount_btc"], "0.00248000")
        self.assertTrue(C.verify_covenant(v2, fork_rules=self.full_rules)["ok"])

        # Early delay < 576 rejected at compile time (and min_delay bypass < 576 rejected!)
        with self.assertRaises(C.CovenantError):
            C.compile_verifier_bond(pid_xonly=self.pub_v0, amount_sats=250_000, delay_blocks=575)
        with self.assertRaises(C.CovenantError):
            C.compile_verifier_bond(pid_xonly=self.pub_v0, amount_sats=250_000, delay_blocks=144, min_delay=144)

        # Offline rule_equiv proof verification
        jid = C.compute_job_id(self.pub_b, self.pub_s, "11" * 32, "22" * 32)
        sig_s = _test_bip340_sign(self.sec_v0, C.work_rule_msg(jid, "S"))
        sig_b = _test_bip340_sign(self.sec_v0, C.work_rule_msg(jid, "B"))
        self.assertTrue(C.verify_rule_equivocation_proof(pid_xonly=self.pub_v0, job_id=jid, sig_s=sig_s, sig_b=sig_b)["slashable"])
        self.assertFalse(C.verify_rule_equivocation_proof(pid_xonly=self.pub_v0, job_id=jid, sig_s=sig_s, sig_b=sig_s)["slashable"])
        self.assertFalse(C.verify_rule_equivocation_proof(pid_xonly=self.pub_v1, job_id=jid, sig_s=sig_s, sig_b=sig_b)["slashable"])

    def test_verifier_bond_admission_and_aggregate_exposure_gate(self):
        v1_bond = C.compile_bond(pid_xonly=self.pub_v0, amount_sats=500_000, delay_blocks=600)
        v2_bonds = [
            C.compile_verifier_bond(pid_xonly=pk, amount_sats=amt, delay_blocks=576)
            for pk, amt in ((self.pub_v0, 200_000), (self.pub_v1, 250_000), (self.pub_v2, 300_000))
        ]
        # Valid Stage-1 v2 bond admitted
        ok = C.verify_verifier_bond_admission(v2_bonds[0], job_value_sats=50_000, active_escrow_total_sats=100_000)
        self.assertTrue(ok["ok"] and ok["admitted"])
        self.assertEqual(ok["min_required_delay"], 576)

        # v1 bond (even with delay=600) rejected for missing rule_equiv!
        r_v1 = C.verify_verifier_bond_admission(v1_bond)
        self.assertFalse(r_v1["admitted"])
        self.assertTrue(any("v2_rule_equiv_present" in e for e in r_v1["errors"]))

        # Stage-2 unbonding bond rejected!
        r_s2 = C.verify_verifier_bond_admission(v2_bonds[0], is_stage1_unspent=False)
        self.assertFalse(r_s2["admitted"])
        self.assertTrue(any("stage1_live_unspent" in e for e in r_s2["errors"]))

        # Insufficient delay for extended horizon (72+144+400+72 = 688 > 576) rejected!
        r_del = C.verify_verifier_bond_admission(v2_bonds[0], t_dispute=400)
        self.assertFalse(r_del["admitted"])
        self.assertTrue(any("unbonding_delay_horizon" in e for e in r_del["errors"]))

        # Aggregate concurrent exposure cap: worst-case 2-subset bond sum = 200k + 250k = 450k
        # 400k active + 49_999 new = 449_999 < 450_000 -> ADMITTED
        comm_ok = C.verify_committee_bond_admission(
            v2_bonds, verifier_xonlys=[self.pub_v0, self.pub_v1, self.pub_v2], threshold=2,
            job_value_sats=49_999, active_escrow_total_sats=400_000,
        )
        self.assertTrue(comm_ok["admitted"])
        self.assertEqual(comm_ok["min_t_subset_bond_sats"], 450_000)

        # 400k active + 50_000 new = 450_000 == 450_000 (not strictly below!) -> REJECTED
        comm_eq = C.verify_committee_bond_admission(
            v2_bonds, verifier_xonlys=[self.pub_v0, self.pub_v1, self.pub_v2], threshold=2,
            job_value_sats=50_000, active_escrow_total_sats=400_000,
        )
        self.assertFalse(comm_eq["admitted"])
        self.assertTrue(any("aggregate_exposure_cap" in e for e in comm_eq["errors"]))

        # Adversarial (#78 Defect 1): duplicate verifier pubkeys / bonds MUST NOT double-count collateral!
        b0_small = C.compile_verifier_bond(pid_xonly=self.pub_v0, amount_sats=100_000, delay_blocks=576)
        comm_dup = C.verify_committee_bond_admission(
            [b0_small, b0_small], verifier_xonlys=[self.pub_v0, self.pub_v0], threshold=2,
            job_value_sats=150_000,
        )
        self.assertFalse(comm_dup["admitted"])
        self.assertFalse(comm_dup["ok"])
        self.assertEqual(comm_dup["min_t_subset_bond_sats"], 0)
        self.assertTrue(any("duplicate_verifier_pubkeys" in e for e in comm_dup["errors"]))
        self.assertTrue(any("duplicate_bond_covenants" in e for e in comm_dup["errors"]))

        # Mixed-case / bytes formatting of duplicate verifier pubkeys & distinct bonds for same subject_xonly MUST fail!
        b0_alt_delay = C.compile_verifier_bond(pid_xonly=self.pub_v0, amount_sats=100_000, delay_blocks=600)
        comm_dup_subj = C.verify_committee_bond_admission(
            [b0_small, b0_alt_delay], verifier_xonlys=[self.pub_v0.upper(), bytes.fromhex(self.pub_v0)], threshold=2,
            job_value_sats=150_000,
        )
        self.assertFalse(comm_dup_subj["admitted"])
        self.assertEqual(comm_dup_subj["min_t_subset_bond_sats"], 0)
        self.assertTrue(any("duplicate_verifier_pubkeys" in e for e in comm_dup_subj["errors"]))
        self.assertTrue(any("duplicate_bond_covenants" in e for e in comm_dup_subj["errors"]))

        # Even with distinct verifier_xonlys, reusing the same bond dict MUST fail!
        comm_dup_bond = C.verify_committee_bond_admission(
            [b0_small, copy.deepcopy(b0_small)], verifier_xonlys=[self.pub_v0, self.pub_v1], threshold=2,
            job_value_sats=50_000,
        )
        self.assertFalse(comm_dup_bond["admitted"])
        self.assertEqual(comm_dup_bond["min_t_subset_bond_sats"], 0)
        self.assertTrue(any("duplicate_bond_covenants" in e for e in comm_dup_bond["errors"]))

        # Unidentified/malformed bond dict missing commitment_hash/script_pubkey/subject_xonly cannot inflate subset bond sum!
        comm_malformed = C.verify_committee_bond_admission(
            [b0_small, {"amount_sats": 10_000_000}], verifier_xonlys=[self.pub_v0, self.pub_v1], threshold=2,
            job_value_sats=50_000,
        )
        self.assertFalse(comm_malformed["admitted"])
        self.assertEqual(comm_malformed["min_t_subset_bond_sats"], 0)

        # Adversarial: hidden backdoor leaf in v2 verifier bond rejected by both verify_covenant & admission gate
        evil_sc = C.push_bytes(bytes.fromhex(self.pub_evil)) + bytes([C.OP_CHECKSIG])
        vb5 = C.build_taproot_tree(
            C.NUMS_XONLY,
            [{"name": lf["name"], "role": lf["role"], "script": bytes.fromhex(lf["script_hex"])} for lf in v2_bonds[0]["leaves"]]
            + [{"name": "evil", "role": "steal", "script": evil_sc}],
            hrp="bc",
        )
        forged_vb = copy.deepcopy(v2_bonds[0])
        for k in ("output_xonly", "output_parity", "merkle_root", "script_pubkey", "address"):
            forged_vb[k] = vb5[k]
        forged_vb["leaves"] = vb5["leaves"][:4]
        forged_vb["stage1"] = {**vb5, "leaves": vb5["leaves"][:4]}
        forged_vb["commitment_hash"] = C.canonical_hash({k: v for k, v in forged_vb.items() if k != "commitment_hash"})
        self.assertFalse(C.verify_covenant(forged_vb)["ok"])
        self.assertFalse(C.verify_verifier_bond_admission(forged_vb)["admitted"])

        # Wired directly into compile_work_escrow_dispute(..., verifier_bonds=...)
        cov = C.compile_work_escrow_dispute(
            buyer_xonly=self.pub_b, seller_xonly=self.pub_s,
            spec_hash="aa" * 32, salt="bb" * 32,
            value_sats=50_000, seller_bond_sats=10_000, buyer_bond_sats=10_000, arb_fee_sats=2_000,
            verifier_xonlys=[self.pub_v0, self.pub_v1, self.pub_v2], threshold=2,
            verifier_bonds=v2_bonds, active_escrow_total_sats=300_000,
        )
        self.assertTrue(C.verify_covenant(cov)["ok"])
        with self.assertRaisesRegex(C.CovenantError, "aggregate_exposure_cap"):
            C.compile_work_escrow_dispute(
                buyer_xonly=self.pub_b, seller_xonly=self.pub_s,
                spec_hash="aa" * 32, salt="bb" * 32,
                value_sats=50_000, seller_bond_sats=10_000, buyer_bond_sats=10_000, arb_fee_sats=2_000,
                verifier_xonlys=[self.pub_v0, self.pub_v1, self.pub_v2], threshold=2,
                verifier_bonds=v2_bonds, active_escrow_total_sats=400_000,
            )


# ------------------------------------------------------------------ 5. Taproot Spillman Channel
class TestSpillmanChannel(unittest.TestCase):
    def setUp(self):
        self.sec_b, self.pub_b = _test_keypair(b"sp-buyer")
        self.sec_s, self.pub_s = _test_keypair(b"sp-seller")
        _, self.pub_evil = _test_keypair(b"sp-evil")
        self.btc_rules = _sample_rules(inquisition=[])

    def test_spillman_compile_state_tx_dust_omission_and_buyer_sig(self):
        ch = C.compile_covenant(
            "spillman",
            {
                "buyer_xonly": self.pub_b,
                "seller_xonly": self.pub_s,
                "capacity_sats": 25_000,
                "step_sats": 100,
                "t_session": 144,
                "opening_floor_sats": 400,
                "fee_sats": 1_000,
            },
            fork_rules=self.btc_rules,
        )
        self.assertEqual(ch["family"], "work_escrow")
        self.assertEqual(ch["profile"], "spillman_channel")
        self.assertEqual(ch["seller_stop_blocks_before_expiry"], 12)
        self.assertTrue(C.verify_spillman_channel(ch, fork_rules=self.btc_rules)["ok"])
        self.assertTrue(C.verify_covenant(ch, fork_rules=self.btc_rules)["ok"])

        # Exact Leaf 1 OP_CHECKSIGADD script matches tools/covenant_perp.py:17
        want_l1 = C.push_bytes(bytes.fromhex(self.pub_b)) + bytes([C.OP_CHECKSIG]) + C.push_bytes(bytes.fromhex(self.pub_s)) + bytes([C.OP_CHECKSIGADD, C.OP_2, C.OP_EQUAL])
        self.assertEqual(ch["leaves"][1]["script_hex"], want_l1.hex())

        # Normal state k=10 (1000 sats Seller, 23_000 sats 1 OP_CSV Buyer change, 1000 fee)
        st10 = C.build_spillman_state_tx(ch, step_k=10, funding_txid="12" * 32, funding_vout=0)
        self.assertTrue(st10["change_emitted"])
        self.assertEqual(len(st10["outputs"]), 2)
        self.assertEqual(st10["seller_sats"], 1_000)
        self.assertEqual(st10["buyer_change_sats"], 23_000)
        self.assertEqual(st10["effective_fee_sats"], 1_000)
        self.assertEqual(st10["conservation_drift_sats"], 0)
        self.assertEqual(st10["outputs"][1]["csv_blocks"], 1)
        self.assertEqual(st10["outputs"][1]["script_pubkey"], ch["buyer_change_output"]["script_pubkey"])

        # 1-round stateless BIP-340 Buyer signature over Leaf 1 sighash
        bsig = _test_bip340_sign(self.sec_b, bytes.fromhex(st10["sighash_hex"]))
        self.assertTrue(C.verify_spillman_buyer_sig(st10, self.pub_b, bsig))
        self.assertFalse(C.verify_spillman_buyer_sig(st10, self.pub_s, bsig))

        # Near-capacity state k=238 (23_800 sats Seller, raw_change=200 < 330 P2TR dust -> OMIT Output 1!)
        st238 = C.build_spillman_state_tx(ch, step_k=238, funding_txid="12" * 32)
        self.assertFalse(st238["change_emitted"])
        self.assertEqual(len(st238["outputs"]), 1)
        self.assertEqual(st238["seller_sats"], 23_800)
        self.assertEqual(st238["buyer_change_sats"], 0)
        self.assertEqual(st238["dust_absorbed_to_fee_sats"], 200)
        self.assertEqual(st238["effective_fee_sats"], 1_200)
        self.assertEqual(st238["conservation_drift_sats"], 0)

    def test_spillman_adversarial_dust_pinning_and_tamper_checks(self):
        # opening_floor_sats < 330 rejected unless accept_dust_abandonment=True
        with self.assertRaisesRegex(C.CovenantError, "330"):
            C.compile_spillman_channel(
                buyer_xonly=self.pub_b, seller_xonly=self.pub_s,
                capacity_sats=25_000, step_sats=100, opening_floor_sats=0,
                accept_dust_abandonment=False,
            )
        ch_acc = C.compile_spillman_channel(
            buyer_xonly=self.pub_b, seller_xonly=self.pub_s,
            capacity_sats=25_000, step_sats=100, opening_floor_sats=0,
            accept_dust_abandonment=True,
        )
        self.assertTrue(C.verify_spillman_channel(ch_acc)["ok"])

        # Sub-dust step k=3 (300 sats < 330) rejected by build_spillman_state_tx
        with self.assertRaisesRegex(C.CovenantError, "330"):
            C.build_spillman_state_tx(ch_acc, step_k=3)
        # Over-capacity step k=241 (24_100 + 1000 > 25_000) rejected
        with self.assertRaises(C.CovenantError):
            C.build_spillman_state_tx(ch_acc, step_k=241)

        # Adversarial: replacing 1 OP_CSV buyer_change_output with raw P2TR (allowing 0-conf pinning!) fails verification
        tampered = copy.deepcopy(ch_acc)
        tampered["buyer_change_output"]["script_pubkey"] = "5120" + self.pub_b
        tampered["commitment_hash"] = C.canonical_hash({k: v for k, v in tampered.items() if k != "commitment_hash"})
        vr = C.verify_spillman_channel(tampered)
        self.assertFalse(vr["ok"])
        self.assertTrue(any("spillman_csv1_change_output" in e for e in vr["errors"]))

        # Adversarial: hidden 3rd backdoor leaf on Spillman channel rejected
        evil_sc = C.push_bytes(bytes.fromhex(self.pub_evil)) + bytes([C.OP_CHECKSIG])
        sp3 = C.build_taproot_tree(
            bytes.fromhex(ch_acc["internal_xonly"]),
            [{"name": lf["name"], "role": lf["role"], "script": bytes.fromhex(lf["script_hex"])} for lf in ch_acc["leaves"]]
            + [{"name": "evil", "role": "steal", "script": evil_sc}],
            hrp="bc",
        )
        forged_sp = copy.deepcopy(ch_acc)
        for k in ("output_xonly", "output_parity", "tweak", "merkle_root", "script_pubkey", "address"):
            forged_sp[k] = sp3[k]
        forged_sp["leaves"] = sp3["leaves"][:2]
        forged_sp["leaf0_timeout_refund"] = forged_sp["leaves"][0]
        forged_sp["leaf1_update_close"] = forged_sp["leaves"][1]
        forged_sp["commitment_hash"] = C.canonical_hash({k: v for k, v in forged_sp.items() if k != "commitment_hash"})
        vr_sp = C.verify_spillman_channel(forged_sp)
        self.assertFalse(vr_sp["ok"])
        self.assertTrue(any("taproot_tree" in e for e in vr_sp["errors"]))


# ------------------------------------------------------------------ 6. REAL C++ qwencoind v29.4.0 -regtest Consensus Suite
@unittest.skipUnless(QWENCOIND_BIN.is_file(), f"qwencoind binary not present at {QWENCOIND_BIN}")
class TestRealQwencoindRegtestConsensus(unittest.TestCase):
    """Executes and mines ALL Profile 1, Profile 2, v2 Verifier Bond `rule_equiv`, and Spillman Channel
    spend paths AND adversarial rejections on the REAL C++ `qwencoind v29.4.0 -regtest` consensus binary."""

    node: Optional[_RegtestNode] = None
    mined_txids: Dict[str, str] = {}

    @classmethod
    def setUpClass(cls) -> None:
        cls.mined_txids = {}
        cls.node = _RegtestNode(QWENCOIND_BIN)
        try:
            cls.node.start()
        except Exception:
            cls.node.stop()
            cls.node = None
            raise

    @classmethod
    def tearDownClass(cls) -> None:
        if os.environ.get("QWM_PRINT_REGTEST_RECEIPTS") == "1" and cls.mined_txids:
            print("\nREGTEST_MINED_TXIDS=" + json.dumps(cls.mined_txids, sort_keys=True), file=sys.stderr, flush=True)
        if cls.node is not None:
            cls.node.stop()
            cls.node = None

    def _spend_leaf_tx(
        self,
        *,
        utxo: Dict[str, Any],
        leaf: Dict[str, Any],
        outputs: Sequence[Tuple[bytes, int]],
        sequence: int,
        witness_items_before_script: Sequence[bytes],
    ) -> Tuple[str, str]:
        inp = {
            "txid": utxo["txid"],
            "vout": int(utxo["vout"]),
            "value": int(utxo["value"]),
            "script_pubkey": utxo["script_pubkey"],
            "sequence": int(sequence),
        }
        leaf_sc = bytes.fromhex(leaf["script_hex"])
        cb = bytes.fromhex(leaf["control_block_hex"])
        return _serialize_segwit_tx([inp], outputs, [list(witness_items_before_script) + [leaf_sc, cb]])

    def _sign_single_input_leaf(
        self,
        *,
        sec: bytes,
        utxo: Dict[str, Any],
        leaf: Dict[str, Any],
        outputs: Sequence[Tuple[bytes, int]],
        sequence: int,
    ) -> bytes:
        inp = {
            "txid": utxo["txid"],
            "vout": int(utxo["vout"]),
            "value": int(utxo["value"]),
            "script_pubkey": utxo["script_pubkey"],
            "sequence": int(sequence),
        }
        sh = C.bip342_tapscript_sighash(
            inputs=[inp],
            outputs=outputs,
            input_index=0,
            leaf_script=bytes.fromhex(leaf["script_hex"]),
        )
        return _test_bip340_sign(sec, sh)

    def _mine_and_assert_confirmed(self, label: str, raw_hex: str, maxburnamount: Optional[str] = None) -> str:
        assert self.node is not None
        txid = self.node.send_tx(raw_hex, maxburnamount=maxburnamount)
        self.node.mine(1)
        info = self.node.rpc("getrawtransaction", [txid, True])
        self.assertGreaterEqual(int(info.get("confirmations", 0)), 1, f"{label} not confirmed")
        self.mined_txids[label] = txid
        return txid

    def test_01_profile1_work_escrow_mech_claim_and_timeout_refund(self):
        assert self.node is not None
        sec_b, pub_b = _test_keypair(b"reg-p1-buyer")
        sec_s, pub_s = _test_keypair(b"reg-p1-seller")
        preimage = hashlib.sha256(b"regtest-zkcp-preimage").digest()
        wrong_preimage = hashlib.sha256(b"wrong-preimage").digest()
        h_exp = hashlib.sha256(preimage).hexdigest()
        dest_s = b"\x51\x20" + bytes.fromhex(pub_s)
        dest_b = b"\x51\x20" + bytes.fromhex(pub_b)

        cov = C.compile_work_escrow_mech(
            buyer_xonly=pub_b, seller_xonly=pub_s, expected_hash=h_exp,
            amount_sats=50_000, scope_kind="zkcp", t_deliver=4, hrp="bcrt",
        )
        self.assertTrue(C.verify_covenant(cov)["ok"])

        # Fund two UTXOs: one for Leaf 0 instant claim, one for Leaf 1 timeout refund
        u_claim = self.node.fund_address(cov["address"], 50_000, cov["script_pubkey"])
        u_refund = self.node.fund_address(cov["address"], 50_000, cov["script_pubkey"])
        self.node.mine(1)

        # Leaf 0: bad preimage MUST be rejected by C++ consensus
        l0 = cov["leaves"][0]
        outs_s = [(dest_s, 49_000)]
        sig_s = self._sign_single_input_leaf(sec=sec_s, utxo=u_claim, leaf=l0, outputs=outs_s, sequence=C.DEFAULT_SEQ)
        _, bad_pre_hex = self._spend_leaf_tx(utxo=u_claim, leaf=l0, outputs=outs_s, sequence=C.DEFAULT_SEQ, witness_items_before_script=[sig_s, wrong_preimage])
        ok, reason = self.node.test_accept(bad_pre_hex)
        self.assertFalse(ok, "wrong preimage must be rejected")
        self.assertIn("EQUALVERIFY", reason.upper())

        # Leaf 0: wrong signer (Buyer signing Seller's leaf) MUST be rejected
        sig_wrong = self._sign_single_input_leaf(sec=sec_b, utxo=u_claim, leaf=l0, outputs=outs_s, sequence=C.DEFAULT_SEQ)
        _, bad_sig_hex = self._spend_leaf_tx(utxo=u_claim, leaf=l0, outputs=outs_s, sequence=C.DEFAULT_SEQ, witness_items_before_script=[sig_wrong, preimage])
        ok, _ = self.node.test_accept(bad_sig_hex)
        self.assertFalse(ok, "wrong signer must be rejected")

        # Leaf 0: honest preimage + Seller sig mines cleanly!
        _, good_l0_hex = self._spend_leaf_tx(utxo=u_claim, leaf=l0, outputs=outs_s, sequence=C.DEFAULT_SEQ, witness_items_before_script=[sig_s, preimage])
        self._mine_and_assert_confirmed("profile1_leaf0_mech_claim", good_l0_hex)

        # Leaf 1: early timeout refund before T_deliver=4 blocks MUST be rejected (non-BIP68-final)
        l1 = cov["leaves"][1]
        outs_b = [(dest_b, 49_000)]
        sig_b = self._sign_single_input_leaf(sec=sec_b, utxo=u_refund, leaf=l1, outputs=outs_b, sequence=4)
        _, refund_hex = self._spend_leaf_tx(utxo=u_refund, leaf=l1, outputs=outs_b, sequence=4, witness_items_before_script=[sig_b])
        ok, reason = self.node.test_accept(refund_hex)
        self.assertFalse(ok, "early Leaf 1 refund must fail CSV")
        self.assertIn("non-BIP68-final", reason)

        # Advance 3 more blocks (1 already mined after claim -> total >= 4 confs) -> mines cleanly!
        self.node.mine(3)
        self._mine_and_assert_confirmed("profile1_leaf1_timeout_refund", refund_hex)

    def test_02_profile2_all_paths_pins_ctv_tampers_and_maxburnamount(self):
        assert self.node is not None
        sec_b, pub_b = _test_keypair(b"reg-p2-buyer")
        sec_s, pub_s = _test_keypair(b"reg-p2-seller")
        v_secs_pubs = [_test_keypair(f"reg-p2-v{i}".encode()) for i in range(3)]
        v_pubs = [p for _, p in v_secs_pubs]
        spec_h = hashlib.sha256(b"regtest-p2-spec").hexdigest()
        salt = hashlib.sha256(b"regtest-p2-salt").hexdigest()

        cov = C.compile_work_escrow_dispute(
            buyer_xonly=pub_b, seller_xonly=pub_s,
            spec_hash=spec_h, salt=salt,
            value_sats=50_000, seller_bond_sats=10_000, buyer_bond_sats=10_000, arb_fee_sats=2_000,
            verifier_xonlys=v_pubs, threshold=2,
            t_deliver=4, t_challenge=4, t_dispute=4, safety_margin=4,
            hrp="bcrt",
        )
        self.assertTrue(C.verify_covenant(cov)["ok"])
        v1_sats = cov["v1_funded_sats"]
        v2_sats = cov["v2_claimed_sats"]
        v3_sats = cov["v3_dispute_sats"]
        buyer_spk = b"\x51\x20" + bytes.fromhex(pub_b)
        seller_spk = b"\x51\x20" + bytes.fromhex(pub_s)
        buyer_addr = C.segwit_encode("bcrt", 1, bytes.fromhex(pub_b))

        s1_claim, s1_timeout = cov["stage1"]["leaves"][0], cov["stage1"]["leaves"][1]
        s2_finalize, s2_challenge = cov["stage2"]["leaves"][0], cov["stage2"]["leaves"][1]
        s3_map = {lf["name"]: lf for lf in cov["stage3"]["leaves"]}
        d_out = hashlib.sha256(b"deliverable-output-digest").digest()
        claim_sig = _test_bip340_sign(sec_s, C.work_claim_msg(cov["job_id"], d_out))
        m_s = bytes.fromhex(cov["ruling_msg_seller"])
        m_b = bytes.fromhex(cov["ruling_msg_buyer"])

        def build_tx_claim(u_funded: Dict[str, Any]) -> Tuple[str, str]:
            outs = [(bytes.fromhex(o["script_pubkey"]), int(o["sats"])) for o in s1_claim["outputs_spec"]]
            tx_sig = self._sign_single_input_leaf(sec=sec_s, utxo=u_funded, leaf=s1_claim, outputs=outs, sequence=C.DEFAULT_SEQ)
            return self._spend_leaf_tx(utxo=u_funded, leaf=s1_claim, outputs=outs, sequence=C.DEFAULT_SEQ, witness_items_before_script=[tx_sig, claim_sig, d_out])

        def build_tx_challenge(u_claimed: Dict[str, Any], u_buyer_in1: Dict[str, Any]) -> Tuple[str, str]:
            outs = [(bytes.fromhex(o["script_pubkey"]), int(o["sats"])) for o in s2_challenge["outputs_spec"]]
            inputs = [
                {"txid": u_claimed["txid"], "vout": int(u_claimed["vout"]), "value": int(u_claimed["value"]), "script_pubkey": u_claimed["script_pubkey"], "sequence": 1},
                {"txid": u_buyer_in1["txid"], "vout": int(u_buyer_in1["vout"]), "value": int(u_buyer_in1["value"]), "script_pubkey": u_buyer_in1["script_pubkey"], "sequence": C.DEFAULT_SEQ},
            ]
            sh0 = C.bip342_tapscript_sighash(inputs=inputs, outputs=outs, input_index=0, leaf_script=bytes.fromhex(s2_challenge["script_hex"]))
            sig0 = _test_bip340_sign(sec_b, sh0)
            sh1 = _bip341_keypath_sighash(inputs=inputs, outputs=outs, input_index=1)
            sig1 = _test_bip340_sign(sec_b, sh1)
            wit0 = [sig0, bytes.fromhex(s2_challenge["script_hex"]), bytes.fromhex(s2_challenge["control_block_hex"])]
            wit1 = [sig1]
            return _serialize_segwit_tx(inputs, outs, [wit0, wit1])

        # ---- Path A: Leaf 1B TX_TIMEOUT_REFUND (early reject + maxburnamount guard + mine) ----
        u_a = self.node.fund_address(cov["address"], v1_sats, cov["script_pubkey"])
        self.node.mine(1)
        to_outs = [(bytes.fromhex(o["script_pubkey"]), int(o["sats"])) for o in s1_timeout["outputs_spec"]]
        _, to_hex = self._spend_leaf_tx(utxo=u_a, leaf=s1_timeout, outputs=to_outs, sequence=4, witness_items_before_script=[])
        ok, reason = self.node.test_accept(to_hex)
        self.assertFalse(ok)
        self.assertIn("non-BIP68-final", reason)
        self.node.mine(3)
        # Without explicit maxburnamount, C++ RPC sendrawtransaction MUST reject burn (code -25)!
        with self.assertRaises(_RPCError) as ctx:
            self.node.send_tx(to_hex, maxburnamount=None)
        self.assertEqual(ctx.exception.code, -25)
        self._mine_and_assert_confirmed("profile2_leaf1b_timeout_refund", to_hex, maxburnamount=s1_timeout["maxburnamount_btc"])

        # ---- Path B: Leaf 1A TX_CLAIM (1-sat CTV tamper rejected) -> Leaf 2A TX_FINALIZE (early rejected -> mined) ----
        u_b = self.node.fund_address(cov["address"], v1_sats, cov["script_pubkey"])
        self.node.mine(1)
        # 1-sat tampered TX_CLAIM MUST be rejected by C++ OP_CTV!
        tamp_outs = [(bytes.fromhex(s1_claim["outputs_spec"][0]["script_pubkey"]), v2_sats - 1), (seller_spk, 331)]
        tamp_sig = self._sign_single_input_leaf(sec=sec_s, utxo=u_b, leaf=s1_claim, outputs=tamp_outs, sequence=C.DEFAULT_SEQ)
        _, tamp_hex = self._spend_leaf_tx(utxo=u_b, leaf=s1_claim, outputs=tamp_outs, sequence=C.DEFAULT_SEQ, witness_items_before_script=[tamp_sig, claim_sig, d_out])
        ok, _ = self.node.test_accept(tamp_hex)
        self.assertFalse(ok, "1-sat CTV tamper on TX_CLAIM must be rejected")

        claim_b_txid, claim_b_hex = build_tx_claim(u_b)
        self._mine_and_assert_confirmed("profile2_leaf1a_tx_claim", claim_b_hex)
        u_b_claimed = {"txid": claim_b_txid, "vout": 0, "value": v2_sats, "script_pubkey": cov["stage2"]["script_pubkey"]}
        fin_outs = [(seller_spk, v2_sats - 1000)]
        fin_sig = self._sign_single_input_leaf(sec=sec_s, utxo=u_b_claimed, leaf=s2_finalize, outputs=fin_outs, sequence=4)
        _, fin_hex = self._spend_leaf_tx(utxo=u_b_claimed, leaf=s2_finalize, outputs=fin_outs, sequence=4, witness_items_before_script=[fin_sig])
        ok, reason = self.node.test_accept(fin_hex)
        self.assertFalse(ok)
        self.assertIn("non-BIP68-final", reason)
        self.node.mine(3)
        self._mine_and_assert_confirmed("profile2_leaf2a_tx_finalize", fin_hex)

        # ---- Path C: 0-conf pin rejection on TX_CHALLENGE -> TX_CHALLENGE -> Leaf 3A_{0_2} TX_SELLER_WINS + verifier 1 OP_CSV spend ----
        u_c = self.node.fund_address(cov["address"], v1_sats, cov["script_pubkey"])
        i_b_c = self.node.fund_address(buyer_addr, cov["buyer_bond_sats"] + cov["anchor_sats"] + 1_200, buyer_spk.hex())
        self.node.mine(1)
        # Broadcast TX_CLAIM into mempool WITHOUT mining yet -> test 0-conf TX_CHALLENGE pin rejection!
        claim_c_txid, claim_c_hex = build_tx_claim(u_c)
        self.node.send_tx(claim_c_hex)
        u_c_claimed = {"txid": claim_c_txid, "vout": 0, "value": v2_sats, "script_pubkey": cov["stage2"]["script_pubkey"]}
        chal_c_txid, chal_c_hex = build_tx_challenge(u_c_claimed, i_b_c)
        ok, reason = self.node.test_accept(chal_c_hex)
        self.assertFalse(ok, "0-conf TX_CHALLENGE spending unconfirmed U_CLAIMED must be rejected")
        self.assertIn("non-BIP68-final", reason)
        # Now confirm TX_CLAIM (1 block) -> TX_CHALLENGE succeeds!
        self.node.mine(1)
        self._mine_and_assert_confirmed("profile2_leaf2b_tx_challenge", chal_c_hex)

        u_c_disp = {"txid": chal_c_txid, "vout": 0, "value": v3_sats, "script_pubkey": cov["stage3"]["script_pubkey"]}
        lf_sw02 = s3_map["seller_wins_0_2"]
        sw_outs = [(bytes.fromhex(o["script_pubkey"]), int(o["sats"])) for o in lf_sw02["outputs_spec"]]
        sig_v0_s = _test_bip340_sign(v_secs_pubs[0][0], m_s)
        sig_v2_s = _test_bip340_sign(v_secs_pubs[2][0], m_s)
        sig_v1_s = _test_bip340_sign(v_secs_pubs[1][0], m_s)

        # Wrong verifier signature (v1 instead of v2) MUST be rejected by C++ OP_CSFS!
        _, bad_sw_sig_hex = self._spend_leaf_tx(utxo=u_c_disp, leaf=lf_sw02, outputs=sw_outs, sequence=1, witness_items_before_script=[sig_v1_s, sig_v0_s])
        ok, _ = self.node.test_accept(bad_sw_sig_hex)
        self.assertFalse(ok, "wrong verifier subset sig must be rejected")

        # 1-sat tampered CTV output MUST be rejected by C++ OP_CTV!
        bad_sw_outs = [(sw_outs[0][0], sw_outs[0][1] + 1), sw_outs[1], sw_outs[2], (sw_outs[3][0], sw_outs[3][1] - 1)]
        _, bad_sw_ctv_hex = self._spend_leaf_tx(utxo=u_c_disp, leaf=lf_sw02, outputs=bad_sw_outs, sequence=1, witness_items_before_script=[sig_v2_s, sig_v0_s])
        ok, _ = self.node.test_accept(bad_sw_ctv_hex)
        self.assertFalse(ok, "1-sat CTV tamper on TX_SELLER_WINS must be rejected")

        # Broadcast valid Leaf 3A_{0_2} into mempool -> test verifier 0's 1 OP_CSV payout cannot be 0-conf pinned!
        sw_txid, sw_hex = self._spend_leaf_tx(utxo=u_c_disp, leaf=lf_sw02, outputs=sw_outs, sequence=1, witness_items_before_script=[sig_v2_s, sig_v0_s])
        self.node.send_tx(sw_hex, maxburnamount=lf_sw02["maxburnamount_btc"])
        vp0 = cov["verifier_payout_outputs"][0]
        u_v0_fee = {"txid": sw_txid, "vout": 1, "value": cov["signer_fee_sats"], "script_pubkey": vp0["script_pubkey"]}
        v0_sweep_outs = [(b"\x51\x20" + bytes.fromhex(v_pubs[0]), cov["signer_fee_sats"] - 300)]
        v0_sig = self._sign_single_input_leaf(sec=v_secs_pubs[0][0], utxo=u_v0_fee, leaf=vp0["leaves"][0], outputs=v0_sweep_outs, sequence=1)
        _, v0_sweep_hex = self._spend_leaf_tx(utxo=u_v0_fee, leaf=vp0["leaves"][0], outputs=v0_sweep_outs, sequence=1, witness_items_before_script=[v0_sig])
        ok, reason = self.node.test_accept(v0_sweep_hex)
        self.assertFalse(ok, "verifier 1 OP_CSV fee must block 0-conf pin")
        self.assertIn("non-BIP68-final", reason)
        self.node.mine(1)
        self.mined_txids["profile2_leaf3a_seller_wins_0_2"] = sw_txid
        self._mine_and_assert_confirmed("profile2_verifier0_csv1_fee_sweep", v0_sweep_hex)

        # ---- Path D: Leaf 3B_{1_2} TX_BUYER_WINS (absent verifier 0 gets 0 outputs) ----
        u_d = self.node.fund_address(cov["address"], v1_sats, cov["script_pubkey"])
        i_b_d = self.node.fund_address(buyer_addr, cov["buyer_bond_sats"] + cov["anchor_sats"] + 1_200, buyer_spk.hex())
        self.node.mine(1)
        claim_d_txid, claim_d_hex = build_tx_claim(u_d)
        self.node.send_tx(claim_d_hex)
        self.node.mine(1)
        chal_d_txid, chal_d_hex = build_tx_challenge(
            {"txid": claim_d_txid, "vout": 0, "value": v2_sats, "script_pubkey": cov["stage2"]["script_pubkey"]}, i_b_d
        )
        self.node.send_tx(chal_d_hex)
        self.node.mine(1)
        lf_bw12 = s3_map["buyer_wins_1_2"]
        bw_outs = [(bytes.fromhex(o["script_pubkey"]), int(o["sats"])) for o in lf_bw12["outputs_spec"]]
        sig_v1_b = _test_bip340_sign(v_secs_pubs[1][0], m_b)
        sig_v2_b = _test_bip340_sign(v_secs_pubs[2][0], m_b)
        _, bw_hex = self._spend_leaf_tx(
            utxo={"txid": chal_d_txid, "vout": 0, "value": v3_sats, "script_pubkey": cov["stage3"]["script_pubkey"]},
            leaf=lf_bw12, outputs=bw_outs, sequence=1, witness_items_before_script=[sig_v2_b, sig_v1_b],
        )
        self._mine_and_assert_confirmed("profile2_leaf3b_buyer_wins_1_2", bw_hex, maxburnamount=lf_bw12["maxburnamount_btc"])

        # ---- Path E: Leaf 3C TX_ESCAPE (early rejected -> mined at T_dispute=4, burning V) ----
        u_e = self.node.fund_address(cov["address"], v1_sats, cov["script_pubkey"])
        i_b_e = self.node.fund_address(buyer_addr, cov["buyer_bond_sats"] + cov["anchor_sats"] + 1_200, buyer_spk.hex())
        self.node.mine(1)
        claim_e_txid, claim_e_hex = build_tx_claim(u_e)
        self.node.send_tx(claim_e_hex)
        self.node.mine(1)
        chal_e_txid, chal_e_hex = build_tx_challenge(
            {"txid": claim_e_txid, "vout": 0, "value": v2_sats, "script_pubkey": cov["stage2"]["script_pubkey"]}, i_b_e
        )
        self.node.send_tx(chal_e_hex)
        self.node.mine(1)
        lf_esc = s3_map["escape"]
        esc_outs = [(bytes.fromhex(o["script_pubkey"]), int(o["sats"])) for o in lf_esc["outputs_spec"]]
        _, esc_hex = self._spend_leaf_tx(
            utxo={"txid": chal_e_txid, "vout": 0, "value": v3_sats, "script_pubkey": cov["stage3"]["script_pubkey"]},
            leaf=lf_esc, outputs=esc_outs, sequence=4, witness_items_before_script=[],
        )
        ok, reason = self.node.test_accept(esc_hex)
        self.assertFalse(ok)
        self.assertIn("non-BIP68-final", reason)
        self.node.mine(3)
        self._mine_and_assert_confirmed("profile2_leaf3c_tx_escape", esc_hex, maxburnamount=lf_esc["maxburnamount_btc"])

    def test_03_verifier_bond_v2_rule_equiv_stage1_and_stage2_burn(self):
        assert self.node is not None
        sec_v, pub_v = _test_keypair(b"reg-vb-verifier")
        sec_other, _ = _test_keypair(b"reg-vb-other")
        bond = C.compile_verifier_bond(pid_xonly=pub_v, own_xonly=pub_v, amount_sats=200_000, delay_blocks=576, hrp="bcrt")
        self.assertTrue(C.verify_covenant(bond)["ok"])

        u_s1 = self.node.fund_address(bond["address"], 200_000, bond["script_pubkey"])
        u_s1_unbond = self.node.fund_address(bond["address"], 200_000, bond["script_pubkey"])
        self.node.mine(1)

        jid = hashlib.sha256(b"regtest-equiv-job").digest()
        sig_s = _test_bip340_sign(sec_v, C.work_rule_msg(jid, "S"))
        sig_b = _test_bip340_sign(sec_v, C.work_rule_msg(jid, "B"))
        sig_forged = _test_bip340_sign(sec_other, C.work_rule_msg(jid, "B"))

        burn_spk = bytes.fromhex(bond["burn_policy"]["burn_script_pubkey"])
        lf_re1 = bond["leaves"][3]
        self.assertEqual(lf_re1["name"], "rule_equiv")
        s1_burn_outs = [(burn_spk, bond["burn_policy"]["stage1_burn_sats"])]

        # Forged sig MUST be rejected
        _, bad_re_hex = self._spend_leaf_tx(utxo=u_s1, leaf=lf_re1, outputs=s1_burn_outs, sequence=C.DEFAULT_SEQ, witness_items_before_script=[sig_s, sig_forged, jid])
        ok, _ = self.node.test_accept(bad_re_hex)
        self.assertFalse(ok, "forged rule_equiv sig must be rejected")

        # Valid Stage-1 rule_equiv burn: rejected without maxburnamount (code -25), mined with exact maxburnamount!
        _, re1_hex = self._spend_leaf_tx(utxo=u_s1, leaf=lf_re1, outputs=s1_burn_outs, sequence=C.DEFAULT_SEQ, witness_items_before_script=[sig_s, sig_b, jid])
        with self.assertRaises(_RPCError) as ctx:
            self.node.send_tx(re1_hex, maxburnamount=None)
        self.assertEqual(ctx.exception.code, -25)
        self._mine_and_assert_confirmed("verifier_bond_v2_stage1_rule_equiv_burn", re1_hex, maxburnamount=lf_re1["maxburnamount_btc"])

        # Unbond -> Stage 2 -> still slashable via Stage-2 rule_equiv during the 576-block unbonding window!
        lf_unbond = bond["leaves"][0]
        unb_outs = [(bytes.fromhex(bond["stage2"]["script_pubkey"]), 200_000 - bond["fee_sats"])]
        sig_unb = self._sign_single_input_leaf(sec=sec_v, utxo=u_s1_unbond, leaf=lf_unbond, outputs=unb_outs, sequence=C.DEFAULT_SEQ)
        unb_txid, unb_hex = self._spend_leaf_tx(utxo=u_s1_unbond, leaf=lf_unbond, outputs=unb_outs, sequence=C.DEFAULT_SEQ, witness_items_before_script=[sig_unb])
        self._mine_and_assert_confirmed("verifier_bond_v2_unbond", unb_hex)

        u_s2 = {"txid": unb_txid, "vout": 0, "value": 200_000 - bond["fee_sats"], "script_pubkey": bond["stage2"]["script_pubkey"]}
        lf_re2 = bond["stage2"]["leaves"][3]
        self.assertEqual(lf_re2["name"], "rule_equiv")
        s2_burn_outs = [(burn_spk, bond["burn_policy"]["stage2_burn_sats"])]
        _, re2_hex = self._spend_leaf_tx(utxo=u_s2, leaf=lf_re2, outputs=s2_burn_outs, sequence=C.DEFAULT_SEQ, witness_items_before_script=[sig_s, sig_b, jid])
        self._mine_and_assert_confirmed("verifier_bond_v2_stage2_rule_equiv_burn", re2_hex, maxburnamount=lf_re2["maxburnamount_btc"])

    def test_04_spillman_channel_leaf1_close_0conf_pin_block_and_leaf0_refund(self):
        assert self.node is not None
        sec_b, pub_b = _test_keypair(b"reg-sp-buyer")
        sec_s, pub_s = _test_keypair(b"reg-sp-seller")

        ch = C.compile_spillman_channel(
            buyer_xonly=pub_b, seller_xonly=pub_s,
            capacity_sats=25_000, step_sats=100, t_session=5,
            opening_floor_sats=400, fee_sats=1_000, hrp="bcrt",
        )
        self.assertTrue(C.verify_spillman_channel(ch)["ok"])

        u_close = self.node.fund_address(ch["address"], 25_000, ch["script_pubkey"])
        u_refund = self.node.fund_address(ch["address"], 25_000, ch["script_pubkey"])
        self.node.mine(1)

        # Build TX_STATE_10 (1000 sats Seller, 23_000 sats 1 OP_CSV Buyer change)
        st = C.build_spillman_state_tx(ch, step_k=10, funding_txid=u_close["txid"], funding_vout=u_close["vout"])
        sh = bytes.fromhex(st["sighash_hex"])
        buyer_sig = _test_bip340_sign(sec_b, sh)
        seller_sig = _test_bip340_sign(sec_s, sh)
        self.assertTrue(C.verify_spillman_buyer_sig(st, pub_b, buyer_sig))

        outs_st = [(bytes.fromhex(o["script_pubkey"]), int(o["sats"])) for o in st["outputs"]]
        lf1 = ch["leaves"][1]

        # Swapped/invalid sig order MUST be rejected by C++ OP_CHECKSIGADD!
        _, bad_order_hex = self._spend_leaf_tx(utxo=u_close, leaf=lf1, outputs=outs_st, sequence=C.DEFAULT_SEQ, witness_items_before_script=[buyer_sig, seller_sig])
        ok, _ = self.node.test_accept(bad_order_hex)
        self.assertFalse(ok, "wrong witness order on OP_CHECKSIGADD must fail")

        # Broadcast valid Leaf 1 TX_STATE_10 (witness bottom->top: [seller_sig64, buyer_sig64]) into mempool
        st_txid, st_hex = self._spend_leaf_tx(utxo=u_close, leaf=lf1, outputs=outs_st, sequence=C.DEFAULT_SEQ, witness_items_before_script=[seller_sig, buyer_sig])
        self.node.send_tx(st_hex)

        # Attempt Buyer 0-conf pin of 1 OP_CSV change output while TX_STATE_10 is unconfirmed -> REJECTED!
        bc_tree = ch["buyer_change_output"]
        u_change = {"txid": st_txid, "vout": 1, "value": 23_000, "script_pubkey": bc_tree["script_pubkey"]}
        pin_outs = [(b"\x51\x20" + bytes.fromhex(pub_b), 22_000)]
        pin_sig = self._sign_single_input_leaf(sec=sec_b, utxo=u_change, leaf=bc_tree["leaves"][0], outputs=pin_outs, sequence=1)
        _, pin_hex = self._spend_leaf_tx(utxo=u_change, leaf=bc_tree["leaves"][0], outputs=pin_outs, sequence=1, witness_items_before_script=[pin_sig])
        ok, reason = self.node.test_accept(pin_hex)
        self.assertFalse(ok, "Buyer 0-conf pin on Spillman 1 OP_CSV change must be rejected")
        self.assertIn("non-BIP68-final", reason)

        # Confirm TX_STATE_10 (1 block) -> Buyer change is now spendable cleanly!
        self.node.mine(1)
        self.mined_txids["spillman_leaf1_state10_close"] = st_txid
        self._mine_and_assert_confirmed("spillman_buyer_csv1_change_spend", pin_hex)

        # Leaf 0 unilateral Buyer refund: early reject -> mine T_session=5 blocks -> mine refund!
        lf0 = ch["leaves"][0]
        ref_outs = [(b"\x51\x20" + bytes.fromhex(pub_b), 24_000)]
        ref_sig = self._sign_single_input_leaf(sec=sec_b, utxo=u_refund, leaf=lf0, outputs=ref_outs, sequence=5)
        _, ref_hex = self._spend_leaf_tx(utxo=u_refund, leaf=lf0, outputs=ref_outs, sequence=5, witness_items_before_script=[ref_sig])
        ok, reason = self.node.test_accept(ref_hex)
        self.assertFalse(ok, "early Spillman Leaf 0 refund must fail CSV")
        self.assertIn("non-BIP68-final", reason)
        self.node.mine(3)
        self._mine_and_assert_confirmed("spillman_leaf0_buyer_timeout_refund", ref_hex)


if __name__ == "__main__":
    unittest.main()
