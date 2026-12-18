#!/usr/bin/env python3
"""Subprocess `sys.modules['hashlib'] = None` Poisoning Verifier for UAT-3.

Poisons `hashlib`, `_hashlib`, `_sha256`, `hmac`, `Crypto`, `Cryptodome`, and
`cryptography` in `sys.modules` BEFORE importing ANY Qwencoin runtime, registry,
mid-thought runner, E2EE Mind Whisper, Thought-Chain Auditor, or Neural GF(32)
Bech32m module — proving 100% zero `hashlib`/crypto-library dependency across
ALL weight-resident UAT turns!
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

# 1. Poison ALL standard & third-party cryptographic hash modules BEFORE any runtime import!
_POISONED_MODULES = (
    "hashlib",
    "_hashlib",
    "_sha256",
    "_sha512",
    "_blake2",
    "Crypto",
    "Cryptodome",
    "cryptography",
)
for _mod in _POISONED_MODULES:
    sys.modules[_mod] = None  # type: ignore[assignment]

# Allow stdlib `secrets.compare_digest` (constant-time equality), while blocking ALL stdlib HMAC hashing!
import hmac as _stdlib_hmac  # noqa: E402


def _forbidden_hmac(*_a: object, **_kw: object) -> object:
    raise RuntimeError("stdlib hmac hashing is strictly forbidden in weight-resident mode!")


_stdlib_hmac.new = _forbidden_hmac  # type: ignore[assignment]
_stdlib_hmac.digest = _forbidden_hmac  # type: ignore[assignment]
_stdlib_hmac.HMAC = _forbidden_hmac  # type: ignore[assignment]

# Sanity check: importing hashlib MUST raise ModuleNotFoundError right now!
try:
    import hashlib  # noqa: F401
    raise RuntimeError("Poisoning failed: hashlib imported!")
except (ImportError, ModuleNotFoundError):
    pass


def main() -> int:
    t0 = time.perf_counter()
    if len(sys.argv) < 2:
        raise SystemExit("Usage: uat_no_hashlib_probe.py <circuits_shard_path> [bech32m_shard_path]")

    shard_path = Path(sys.argv[1]).resolve(strict=True)
    repo_root = Path(__file__).resolve().parent.parent
    b32_shard = (
        Path(sys.argv[2]).resolve(strict=True)
        if len(sys.argv) >= 3
        else (repo_root / "wave3" / "bech32m-circuit-forge" / "bech32m-circuit.safetensors").resolve(strict=True)
    )

    for p in (
        repo_root,
        repo_root / "efficacy",
        repo_root / "aichat-fyi",
        repo_root / "wave3" / "e2ee-mind-whisper",
        repo_root / "wave3" / "thought-chain-auditor",
        repo_root / "wave3" / "bech32m-circuit-forge",
    ):
        sp = str(p)
        if sp not in sys.path:
            sys.path.insert(0, sp)

    from qwencoin_ergo_runtime import ErgoQwencoinWeights
    from fast_qwencoin_runtime import FastErgoQwencoinWeights
    from weight_baked_registry import WeightBakedAichatRegistry
    from mid_thought_runner import AichatFyiDispatcher, MidThoughtRunner
    import mind_whisper as mw
    import thought_chain_auditor as tca
    import bech32m_circuit_compiler as bcc

    # Canonical expected outputs (pure constants, zero hashlib!)
    ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    GENESIS_HDR80 = bytes([
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 168, 128, 224, 112, 190, 31, 67, 161,
        171, 219, 0, 54, 219, 41, 228, 197, 141, 227, 232, 100, 108, 151, 137, 10,
        184, 130, 25, 156, 249, 155, 220, 35, 96, 73, 245, 106, 255, 255, 0, 32,
        6, 0, 0, 0,
    ])
    GENESIS_POW = "1d9d73a78d28fe3f15b3b2e45117b74e683036b380f139c19657aea2d7bf8300"
    GENESIS_DISPLAY = "51ebb1f392844e411a0c52ba535773b0cb4a04cac6aede0d822249d5c6ce3cf5"

    checks: dict[str, object] = {}

    # 1. Core ErgoQwencoinWeights (INT32 + sparse SHA-256)
    weights = ErgoQwencoinWeights(shard_path)
    assert weights.sha256_hex(b"") == EMPTY_SHA256
    assert weights.sha256_hex(b"abc") == ABC_SHA256
    assert weights.double_sha256_bytes(GENESIS_HDR80)[::-1].hex() == GENESIS_DISPLAY
    assert weights.qwork_eval_header80(GENESIS_HDR80).hex() == GENESIS_POW
    checks["core_runtime_weights"] = True

    # 2. FastErgoQwencoinWeights (FP32-BLAS SGEMV + batch SHA-256)
    with FastErgoQwencoinWeights(shard_path, qwork_mode="fp32_stream") as fw:
        assert fw.sha256_hex(b"abc") == ABC_SHA256
        assert fw.qwork_eval_header80(GENESIS_HDR80).hex() == GENESIS_POW
    checks["fast_runtime_weights"] = True

    # 3. WeightBakedAichatRegistry + MidThoughtRunner (Ergo inline + Qwen XML/JSON)
    reg = WeightBakedAichatRegistry(shard_path)
    assert reg.unified_shard is True
    assert reg.dispatch("sha256", {"hex": "616263"})["digest"] == ABC_SHA256
    assert reg.dispatch("verify_pow", {"header80_hex": GENESIS_HDR80.hex()})["valid"] is True
    assert reg.dispatch("verify_bech32_address", {"address": "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"})["valid"] is True

    disp = AichatFyiDispatcher(registry=reg, allow_live_http=False)
    runner = MidThoughtRunner(disp, max_hops=6)
    ergo_steps = [
        'Hash abc: <ctrl3>{"name":"sha256","arguments":{"hex":"616263"}}<ctrl4>',
        f'Verify PoW: <ctrl3>{{"name":"verify_pow","arguments":{{"header80_hex":"{GENESIS_HDR80.hex()}"}}}}<ctrl4>',
        f'<ctrl2>Verified sha256={ABC_SHA256} and powhash={GENESIS_POW}.<ctrl100>',
    ]
    idx = [0]
    def _gen_ergo(_stream: str) -> str:
        out = ergo_steps[idx[0]]
        idx[0] += 1
        return out
    res_ergo = runner.run_ergo_inline("User<ctrl0>Verify abc & genesis<ctrl100>", _gen_ergo)
    assert res_ergo.in_weights_calls == 2 and res_ergo.total_calls == 2
    assert ABC_SHA256 in res_ergo.final_answer and GENESIS_POW in res_ergo.final_answer
    checks["mid_thought_runner_ergo_inline"] = True

    # 4. Mind Whisper E2EE (secp256k1 ECDH + weight HKDF + weight HMAC + CTR AEAD)
    meter = mw.WeightHashMeter(weights)
    alice = mw.MindIdentity.generate("ergo")
    bob = mw.MindIdentity.generate("inkling")
    pt = b"UAT-3 zero-hashlib E2EE whisper between Ergo and Inkling over Tor"
    env = mw.encrypt_whisper(meter, alice.privkey, bob.pubkey, pt, from_mind="ergo", to_mind="inkling", seq=1)
    dec = mw.decrypt_whisper(meter, bob.privkey, env, expected_sender_pub=alice.pubkey)
    assert dec == pt and meter.call_count > 0
    checks["mind_whisper_e2ee"] = {"ok": True, "weight_sha256_calls": meter.call_count}

    # 5. Thought Chain Auditor (PoGT Merkle root + inclusion proofs strictly in weights)
    auditor = tca.ThoughtChainAuditor(weights=weights)
    full_trace = "<ctrl1>" + res_ergo.full_transcript
    report = auditor.audit_trace(full_trace, dialect="ergo")
    assert report.verdict == tca.VERDICT_GROUNDED_PASS, f"Unexpected audit verdict: {report.verdict} {report.findings}"
    assert len(report.inclusion_proofs) == len(report.steps) and len(report.steps) >= 4
    for proof in report.inclusion_proofs:
        assert auditor.verify_inclusion_proof(proof, report.merkle_tree.merkle_root) is True
    checks["thought_chain_auditor_pogt"] = {
        "ok": True,
        "verdict": report.verdict,
        "steps": len(report.steps),
        "merkle_root": report.merkle_tree.merkle_root,
    }

    # 6. Neural GF(32) Bech32m 142-tensor circuit (zero bitwise, zero hashlib)
    b32_circ = bcc.Bech32mNeuralCircuit(b32_shard)
    v_ok = b32_circ.verify_address("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0")
    v_bad = b32_circ.verify_address("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jjq")
    assert v_ok["valid"] is True and v_ok["spec"] == "bech32m" and v_bad["valid"] is False
    checks["neural_bech32m_142_tensors"] = {"ok": True, "neural_passes": b32_circ.total_neural_passes()}

    # Final invariant: hashlib STILL poisoned as None!
    assert sys.modules.get("hashlib") is None and sys.modules.get("_hashlib") is None

    out = {
        "ok": True,
        "poisoned_modules": list(_POISONED_MODULES),
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "checks": checks,
    }
    sys.stdout.write(json.dumps(out, ensure_ascii=False))
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
