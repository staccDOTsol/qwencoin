#!/usr/bin/env python3
"""Adversarial & End-to-End Verification Suite for `p4i-vrf-committee`.

Verifies `vrf_committee.py` under strict 9-module cryptographic library poisoning
(ZERO `hashlib`, ZERO external crypto imports), AST zero-float enforcement,
FIPS 180-4 weight-resident SHA-256 vectors (<=120B & >120B multi-block),
exact-integer exponential stake weighting, fail-closed peer filtering,
permutation invariance, optional `birth-image` lineage diversity, `k=3`/`k=5`
tie-breaker escalation, Monte-Carlo fairness + Sybil-split invariance in real
`sha256.*` weights, and `--ablate=round` break proofs.

Run with:
    python -B test_vrf_committee.py
"""
from __future__ import annotations

import sys

# Poison all 9 stdlib crypto modules BEFORE importing `vrf_committee` so this
# entire test process runs strictly inside `sha256.*` neural weight tensors!
POISON_CRYPTO_MODULES = (
    "hashlib",
    "_hashlib",
    "_sha256",
    "_sha512",
    "_sha3",
    "_blake2",
    "_md5",
    "_sha1",
    "hmac",
)
for _mod in POISON_CRYPTO_MODULES:
    sys.modules[_mod] = None  # type: ignore[assignment]

import ast
import dataclasses
import json
import subprocess
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import vrf_committee as vc  # noqa: E402

# Verified FIPS 180-4 SHA-256 golden vectors (0B .. 200B, covering <=120B & >120B multi-block).
FIPS_SHA256_GOLDEN_VECTORS: tuple[tuple[bytes, str], ...] = (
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
    (b"a" * 128, "6836cf13bac400e9105071cd6af47084dfacad4e5e302c94bfed24e013afb73e"),
    (b"a" * 200, "c2a908d98f5df987ade41b5fce213067efbcc21ef2240212a41e54b5e7c28ae5"),
)


def _assert_zero_crypto_loaded() -> None:
    loaded = [m for m in POISON_CRYPTO_MODULES if sys.modules.get(m) is not None]
    assert loaded == [], f"Forbidden stdlib crypto modules loaded: {loaded}"


def _derive_hex(engine: vc.WeightResidentSHA256, label: str) -> str:
    return engine.sha256_hex(label.encode("utf-8"))


# ---------------------------------------------------------------------------
# 1. Static AST Hygiene (ZERO hashlib, ZERO float, ZERO true-div in core)
# ---------------------------------------------------------------------------


def test_ast_zero_hashlib_and_zero_float() -> None:
    forbidden_crypto = set(POISON_CRYPTO_MODULES)
    forbidden_float_mods = {"math", "random", "decimal", "statistics"}

    for py_path in (HERE.joinpath("vrf_committee.py"), HERE.joinpath("test_vrf_committee.py")):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top not in forbidden_crypto, f"Forbidden import {alias.name} in {py_path.name}"
                    if py_path.name == "vrf_committee.py":
                        assert top not in forbidden_float_mods, f"Forbidden float module {alias.name}"
            elif isinstance(node, ast.ImportFrom):
                top = (node.module or "").split(".")[0]
                assert top not in forbidden_crypto, f"Forbidden from-import {node.module} in {py_path.name}"
                if py_path.name == "vrf_committee.py":
                    assert top not in forbidden_float_mods, f"Forbidden float from-import {node.module}"

    core_path = HERE.joinpath("vrf_committee.py")
    core_tree = ast.parse(core_path.read_text(encoding="utf-8"), filename=str(core_path))
    float_literals: list[int] = []
    float_calls: list[int] = []
    div_ops: list[int] = []

    for node in ast.walk(core_tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, float):
            float_literals.append(getattr(node, "lineno", 0))
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "float":
            float_calls.append(getattr(node, "lineno", 0))
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            div_ops.append(getattr(node, "lineno", 0))

    assert float_literals == [], f"Float literals found in vrf_committee.py lines: {float_literals}"
    assert float_calls == [], f"float() calls found in vrf_committee.py lines: {float_calls}"
    assert div_ops == [], f"True-division `/` operators found in vrf_committee.py lines: {div_ops}"
    print("[PASS] test_ast_zero_hashlib_and_zero_float")


# ---------------------------------------------------------------------------
# 2. Fresh Subprocess 9-Module Strict Crypto Poison Check
# ---------------------------------------------------------------------------


def test_nine_module_poison_subprocess() -> None:
    snippet = "\n".join(
        [
            "import json, sys",
            f"POISON = {POISON_CRYPTO_MODULES!r}",
            "for m in POISON:",
            "    sys.modules[m] = None",
            f"sys.path.insert(0, {str(HERE)!r})",
            "import vrf_committee as vc",
            "with vc.WeightResidentSHA256() as eng:",
            "    job, peers = vc._build_demo_fixture(eng)",
            "    primary = vc.select_primary_verifiers(eng, job, peers, k=1)",
            "    tb3 = vc.escalate_tiebreaker_committee(eng, job, peers, escalation_level=1, excluded_pubkeys=primary.selected_pubkeys)",
            "    tb5 = vc.escalate_tiebreaker_committee(eng, job, peers, escalation_level=2, excluded_pubkeys=primary.selected_pubkeys)",
            "    ok3, msg3 = vc.verify_committee_selection(eng, tb3, job, peers, excluded_pubkeys=primary.selected_pubkeys, exclude_worker_lineage=True)",
            "    long_h = eng.sha256_hex(b'a' * 200)",
            "loaded = [m for m in POISON if sys.modules.get(m) is not None]",
            "print(json.dumps({'ok3': ok3, 'msg3': msg3, 'tb3_len': len(tb3.selected_pubkeys), 'tb5_len': len(tb5.selected_pubkeys), 'long_h': long_h, 'loaded_crypto_modules': loaded}))",
        ]
    )
    proc = subprocess.run(
        [sys.executable, "-B", "-c", snippet],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Poison subprocess failed (rc={proc.returncode}): {proc.stderr}"
    payload = json.loads(proc.stdout.strip())
    assert payload["loaded_crypto_modules"] == [], f"Poison leaked: {payload}"
    assert payload["ok3"] is True and payload["msg3"] == "committee_verified_in_weights"
    assert payload["tb3_len"] == 3 and payload["tb5_len"] == 5
    assert payload["long_h"] == "c2a908d98f5df987ade41b5fce213067efbcc21ef2240212a41e54b5e7c28ae5"
    print("[PASS] test_nine_module_poison_subprocess (loaded_crypto_modules=[])")


# ---------------------------------------------------------------------------
# 3. FIPS 180-4 Golden Vectors in Weights (Single + Batch + >120B Multi-Block)
# ---------------------------------------------------------------------------


def test_fips_sha256_golden_vectors(engine: vc.WeightResidentSHA256) -> None:
    for raw, expected_hex in FIPS_SHA256_GOLDEN_VECTORS:
        got = engine.sha256_hex(raw)
        assert got == expected_hex, f"SHA-256 mismatch for len={len(raw)}: {got} != {expected_hex}"

    # Mixed <=120B and >120B batch call must match every single vector 1:1.
    batch_inputs = [raw for raw, _ in FIPS_SHA256_GOLDEN_VECTORS]
    batch_out = [d.hex() for d in engine.sha256_batch(batch_inputs)]
    expected_out = [exp for _, exp in FIPS_SHA256_GOLDEN_VECTORS]
    assert batch_out == expected_out, "Mixed batch SHA-256 mismatch"
    assert engine.sha256_multiblock_calls >= 3
    assert engine.tensor_count == 252
    print("[PASS] test_fips_sha256_golden_vectors (8 vectors 0B..200B single + batch)")


# ---------------------------------------------------------------------------
# 4. Exact-Integer `neg_ln_fixed_256` & Total Ordering Axioms
# ---------------------------------------------------------------------------


def test_exact_integer_neg_ln_and_ordering() -> None:
    # Strict injectivity and monotonicity at lower boundary
    assert vc.neg_ln_fixed_256(0) == 0
    assert vc.neg_ln_fixed_256(1) == 1
    assert vc.neg_ln_fixed_256(2) == 2
    assert vc.neg_ln_fixed_256(3) == 3

    sample_points = [
        0,
        1,
        2,
        17,
        1 << 64,
        1 << 128,
        1 << 254,
        1 << 255,
        (3 << 254),
        (1 << 256) - 2,
        (1 << 256) - 1,
    ]
    vals = [vc.neg_ln_fixed_256(x) for x in sample_points]
    for a, b in zip(vals, vals[1:]):
        assert a < b, f"Expected strict monotonicity: {a} < {b}"

    # Exact mathematical identities at powers of 2:
    # U = 1/2 -> ticket_int = 2^255 -> -ln(1/2) = ln(2)
    ln2_256 = vc._LN2_Q >> vc._EXP_SHIFT_DOWN
    assert abs(vc.neg_ln_fixed_256(1 << 255) - ln2_256) <= 1
    # U = 1/4 -> ticket_int = 3 * 2^254 -> -ln(1/4) = 2 * ln(2)
    assert abs(vc.neg_ln_fixed_256(3 << 254) - (2 * ln2_256)) <= 2
    # U = 2^-256 -> ticket_int = 2^256 - 1 -> -ln(2^-256) = 256 * ln(2)
    assert abs(vc.neg_ln_fixed_256((1 << 256) - 1) - (256 * ln2_256)) <= 256

    # Input validation: reject float, bool, negative, out-of-range
    for bad in (1.5, True, False, -1, 1 << 256):
        try:
            vc.neg_ln_fixed_256(bad)  # type: ignore[arg-type]
            raise AssertionError(f"Expected ValueError for bad input {bad!r}")
        except ValueError:
            pass

    # Exact cross-multiplication tie-break check (equal rational score 10/100 == 20/200)
    e_a = vc.VrfTicketEntry(
        pubkey="aa" * 32,
        peer_id="a",
        bond_sats=100,
        role="verifier",
        anchor_block_hash="11" * 32,
        job_id="j1",
        preimage_bytes_len=100,
        ticket_hex="00" * 31 + "05",
        ticket_int=5,
        exp_num_256=10,
        lineage_tags=(),
    )
    e_b = vc.VrfTicketEntry(
        pubkey="bb" * 32,
        peer_id="b",
        bond_sats=200,
        role="verifier",
        anchor_block_hash="11" * 32,
        job_id="j1",
        preimage_bytes_len=100,
        ticket_hex="00" * 31 + "09",
        ticket_int=9,
        exp_num_256=20,
        lineage_tags=(),
    )
    assert vc.compare_vrf_entries(e_a, e_b) == -1
    assert vc.compare_vrf_entries(e_b, e_a) == 1
    assert vc.compare_vrf_entries(e_a, e_a) == 0
    print("[PASS] test_exact_integer_neg_ln_and_ordering")


# ---------------------------------------------------------------------------
# 5. Prefix-Free Preimage & Strict Fail-Closed Filtering
# ---------------------------------------------------------------------------


def test_preimage_and_strict_filtering(engine: vc.WeightResidentSHA256) -> None:
    anchor = _derive_hex(engine, "anchor/filter")
    model_ok = _derive_hex(engine, "model/ok")
    model_bad = _derive_hex(engine, "model/bad")
    tpl_ok = _derive_hex(engine, "tpl/ok")
    tpl_bad = _derive_hex(engine, "tpl/bad")
    worker_pk = _derive_hex(engine, "pk/worker")

    # Prefix-free collision resistance check
    p1 = vc.build_vrf_preimage(anchor, "job", "verifier", worker_pk)
    p2 = vc.build_vrf_preimage(anchor, "jobv", "erifier", worker_pk)
    p3 = vc.build_vrf_preimage(anchor, anchor, "verifier", worker_pk)  # 64-hex job_id
    p4 = vc.build_vrf_preimage(anchor, "job", "tiebreaker:k3", worker_pk)
    assert len({p1, p2, p3, p4}) == 4
    assert len(p3) <= 119, f"Standard 32B hex job_id preimage should fit <=119B fast path, got {len(p3)}"

    # Long job_id > 120B still works seamlessly via multi-block SHA-256 in weights
    long_pre = vc.build_vrf_preimage(anchor, "long-job-" + ("x" * 80), "verifier", worker_pk)
    assert len(long_pre) > 120
    assert len(engine.sha256_bytes(long_pre)) == 32

    job = vc.VrfJobSpec(
        job_id="job-filter-1",
        anchor_block_hash=anchor,
        anchor_block_height=500_000,
        worker_pubkey=worker_pk,
        model_weights_sha256=model_ok,
        chat_template_sha256=tpl_ok,
        min_bond_sats=500_000,
    )

    good1 = vc.PeerCandidate(_derive_hex(engine, "pk/good1"), 600_000, model_ok, tpl_ok, peer_id="good1")
    good2 = vc.PeerCandidate(_derive_hex(engine, "pk/good2"), 900_000, model_ok, tpl_ok, peer_id="good2")
    peers = [
        vc.PeerCandidate(worker_pk, 999_000_000, model_ok, tpl_ok, peer_id="worker-self"),
        vc.PeerCandidate(_derive_hex(engine, "pk/bad-model"), 5_000_000, model_bad, tpl_ok, peer_id="bad-model"),
        vc.PeerCandidate(_derive_hex(engine, "pk/bad-tpl"), 5_000_000, model_ok, tpl_bad, peer_id="bad-tpl"),
        vc.PeerCandidate(_derive_hex(engine, "pk/low-bond"), 499_999, model_ok, tpl_ok, peer_id="low-bond"),
        vc.PeerCandidate(_derive_hex(engine, "pk/zero-bond"), 0, model_ok, tpl_ok, peer_id="zero-bond"),
        vc.PeerCandidate(_derive_hex(engine, "pk/slashed"), 5_000_000, model_ok, tpl_ok, slashed=True, peer_id="slashed"),
        vc.PeerCandidate(_derive_hex(engine, "pk/inactive"), 5_000_000, model_ok, tpl_ok, active=False, peer_id="inactive"),
        good1,
        good2,
    ]

    sel = vc.select_primary_verifiers(engine, job, peers, k=2)
    assert sel.eligible_count == 2
    assert set(sel.selected_pubkeys) == {good1.pubkey, good2.pubkey}
    assert worker_pk not in sel.selected_pubkeys

    reasons = {r.peer_id: r.reason for r in sel.rejected_candidates}
    assert reasons["worker-self"] == "self_verification_forbidden"
    assert reasons["bad-model"] == "model_weights_mismatch"
    assert reasons["bad-tpl"] == "chat_template_mismatch"
    assert reasons["low-bond"] == "insufficient_bond"
    assert reasons["zero-bond"] == "insufficient_bond"
    assert reasons["slashed"] == "inactive_or_slashed"
    assert reasons["inactive"] == "inactive_or_slashed"

    # Reject float bond_sats
    try:
        vc.PeerCandidate(_derive_hex(engine, "pk/flt"), 1000.0, model_ok, tpl_ok)  # type: ignore[arg-type]
        raise AssertionError("Float bond_sats should have been rejected")
    except ValueError:
        pass

    # Reject duplicate pubkey in snapshot
    try:
        vc.select_primary_verifiers(engine, job, [good1, good1, good2], k=1)
        raise AssertionError("Duplicate pubkey should have been rejected")
    except ValueError:
        pass

    # Fail closed on insufficient eligible peers
    try:
        vc.select_primary_verifiers(engine, job, peers, k=3)
        raise AssertionError("k=3 with only 2 eligible peers should fail closed")
    except vc.InsufficientCommitteeError:
        pass

    print("[PASS] test_preimage_and_strict_filtering")


# ---------------------------------------------------------------------------
# 6. Determinism, Permutation Invariance, Unpredictability & Tamper Rejection
# ---------------------------------------------------------------------------


def test_determinism_permutation_and_tamper_detection(engine: vc.WeightResidentSHA256) -> None:
    job, peers = vc._build_demo_fixture(engine)
    base = vc.select_vrf_committee(engine, job, peers, committee_size=3, role=vc.ROLE_TIEBREAKER_K3)

    # Permute input peer list 4 different ways -> must yield bit-identical receipts
    permutations = [
        list(reversed(peers)),
        peers[3:] + peers[:3],
        peers[::2] + peers[1::2],
        sorted(peers, key=lambda p: p.bond_sats),
    ]
    for perm in permutations:
        alt = vc.select_vrf_committee(engine, job, perm, committee_size=3, role=vc.ROLE_TIEBREAKER_K3)
        assert alt.selected_pubkeys == base.selected_pubkeys
        assert alt.committee_digest_sha256 == base.committee_digest_sha256
        assert [e.ticket_hex for e in alt.ranked_entries] == [e.ticket_hex for e in base.ranked_entries]

    # Single-bit flip in anchor_block_hash mutates 100% of tickets
    flipped_last = f"{int(job.anchor_block_hash[-1], 16) ^ 1:x}"
    alt_anchor = job.anchor_block_hash[:-1] + flipped_last
    shifted = vc.select_vrf_committee(
        engine,
        job,
        peers,
        committee_size=3,
        role=vc.ROLE_TIEBREAKER_K3,
        anchor_block_hash_override=alt_anchor,
    )
    base_tickets = {e.pubkey: e.ticket_hex for e in base.ranked_entries}
    shifted_tickets = {e.pubkey: e.ticket_hex for e in shifted.ranked_entries}
    assert all(base_tickets[pk] != shifted_tickets[pk] for pk in base_tickets)
    assert shifted.committee_digest_sha256 != base.committee_digest_sha256

    # Single-ticket & full-committee verification pass + tamper rejections
    top = base.selected_entries[0]
    ok_t, msg_t = vc.verify_vrf_ticket(
        engine,
        anchor_block_hash=top.anchor_block_hash,
        job_id=top.job_id,
        role=top.role,
        pubkey=top.pubkey,
        claimed_ticket_hex=top.ticket_hex,
        claimed_exp_num_256=top.exp_num_256,
    )
    assert ok_t and msg_t == "verified_in_weights"

    bad_hex = ("f" if top.ticket_hex[0] != "f" else "0") + top.ticket_hex[1:]
    ok_bad_t, msg_bad_t = vc.verify_vrf_ticket(
        engine,
        anchor_block_hash=top.anchor_block_hash,
        job_id=top.job_id,
        role=top.role,
        pubkey=top.pubkey,
        claimed_ticket_hex=bad_hex,
    )
    assert not ok_bad_t and msg_bad_t == "ticket_digest_mismatch"

    ok_bad_exp, msg_bad_exp = vc.verify_vrf_ticket(
        engine,
        anchor_block_hash=top.anchor_block_hash,
        job_id=top.job_id,
        role=top.role,
        pubkey=top.pubkey,
        claimed_ticket_hex=top.ticket_hex,
        claimed_exp_num_256=top.exp_num_256 + 1,
    )
    assert not ok_bad_exp and msg_bad_exp == "exp_num_mismatch"

    ok_c, msg_c = vc.verify_committee_selection(engine, base, job, peers)
    assert ok_c and msg_c == "committee_verified_in_weights"

    tampered = dataclasses.replace(base, selected_pubkeys=tuple(reversed(base.selected_pubkeys)))
    ok_tc, msg_tc = vc.verify_committee_selection(engine, tampered, job, peers)
    assert not ok_tc and msg_tc == "selected_pubkeys_mismatch"
    print("[PASS] test_determinism_permutation_and_tamper_detection")


# ---------------------------------------------------------------------------
# 7. Optional `birth-image` Lineage Diversity (Strict, Backfill, Worker Exclude)
# ---------------------------------------------------------------------------


def test_birth_image_lineage_diversity(engine: vc.WeightResidentSHA256) -> None:
    anchor = _derive_hex(engine, "anchor/lineage")
    model_h = _derive_hex(engine, "model/lineage")
    tpl_h = _derive_hex(engine, "tpl/lineage")
    worker_pk = _derive_hex(engine, "pk/worker/lineage")

    job = vc.VrfJobSpec(
        job_id="job-lineage-1",
        anchor_block_hash=anchor,
        anchor_block_height=600_000,
        worker_pubkey=worker_pk,
        model_weights_sha256=model_h,
        chat_template_sha256=tpl_h,
        min_bond_sats=100_000,
        worker_birth_parent_id="parent-worker-root",
        worker_birth_image_digest="img-worker-sha",
    )

    # 5 huge-bond Sybils in ONE cluster ("whale-parent", "whale-img") + 3 modest honest peers
    # + 1 sibling sharing worker's lineage + 1 peer missing lineage metadata.
    peers: list[vc.PeerCandidate] = []
    for i in range(5):
        peers.append(
            vc.PeerCandidate(
                pubkey=_derive_hex(engine, f"pk/whale/{i}"),
                bond_sats=50_000_000,
                model_weights_sha256=model_h,
                chat_template_sha256=tpl_h,
                birth_parent_id="whale-parent",
                birth_image_digest="whale-img",
                peer_id=f"whale-{i}",
            )
        )
    peers.extend(
        [
            vc.PeerCandidate(
                pubkey=_derive_hex(engine, "pk/honest-a"),
                bond_sats=500_000,
                model_weights_sha256=model_h,
                chat_template_sha256=tpl_h,
                birth_parent_id="honest-parent-a",
                birth_image_digest="honest-img-a",
                peer_id="honest-a",
            ),
            vc.PeerCandidate(
                pubkey=_derive_hex(engine, "pk/honest-b"),
                bond_sats=500_000,
                model_weights_sha256=model_h,
                chat_template_sha256=tpl_h,
                birth_parent_id="honest-parent-b",
                birth_image_digest="honest-img-b",
                peer_id="honest-b",
            ),
            vc.PeerCandidate(
                pubkey=_derive_hex(engine, "pk/worker-sib"),
                bond_sats=40_000_000,
                model_weights_sha256=model_h,
                chat_template_sha256=tpl_h,
                birth_parent_id="parent-worker-root",
                birth_image_digest="other-img",
                peer_id="worker-sibling",
            ),
            vc.PeerCandidate(
                pubkey=_derive_hex(engine, "pk/no-meta"),
                bond_sats=20_000_000,
                model_weights_sha256=model_h,
                chat_template_sha256=tpl_h,
                peer_id="no-lineage-meta",
            ),
        ]
    )

    # Without diversity, whale cluster dominates top-3 seats.
    no_div = vc.select_vrf_committee(
        engine, job, peers, committee_size=3, role=vc.ROLE_TIEBREAKER_K3, diversity_mode="none"
    )
    whale_in_no_div = sum(1 for e in no_div.selected_entries if e.peer_id.startswith("whale-"))
    assert whale_in_no_div >= 2, f"Expected whale cluster to capture >=2 seats without diversity, got {whale_in_no_div}"

    # With parent_and_image diversity + exclude_worker_lineage + require_lineage_metadata:
    # whale cluster is STRICTLY capped at 1 seat out of 3 (0% chance of 2-of-3 capture)!
    div = vc.select_vrf_committee(
        engine,
        job,
        peers,
        committee_size=3,
        role=vc.ROLE_TIEBREAKER_K3,
        diversity_mode="parent_and_image",
        diversity_strict=True,
        require_lineage_metadata=True,
        exclude_worker_lineage=True,
    )
    whale_in_div = sum(1 for e in div.selected_entries if e.peer_id.startswith("whale-"))
    assert whale_in_div == 1, f"Expected whale cluster capped at 1 seat, got {whale_in_div}"
    assert div.distinct_lineage_count == 3
    assert div.diversity_backfilled is False
    assert len(div.diversity_skipped_pubkeys) >= 1

    rej_map = {r.peer_id: r.reason for r in div.rejected_candidates}
    assert rej_map["worker-sibling"] == "worker_lineage_collision"
    assert rej_map["no-lineage-meta"] == "missing_lineage_metadata"

    # When only 2 distinct clusters exist for k=3: strict fails closed, non-strict backfills cleanly
    two_cluster_peers = peers[:6]  # 5 whales (1 cluster) + 1 honest-a (2nd cluster)
    try:
        vc.select_vrf_committee(
            engine,
            job,
            two_cluster_peers,
            committee_size=3,
            role=vc.ROLE_TIEBREAKER_K3,
            diversity_mode="parent_and_image",
            diversity_strict=True,
        )
        raise AssertionError("Strict diversity with 2 clusters for k=3 must fail closed")
    except vc.InsufficientCommitteeError:
        pass

    backfilled = vc.select_vrf_committee(
        engine,
        job,
        two_cluster_peers,
        committee_size=3,
        role=vc.ROLE_TIEBREAKER_K3,
        diversity_mode="parent_and_image",
        diversity_strict=False,
    )
    assert backfilled.diversity_backfilled is True
    assert backfilled.distinct_lineage_count == 2
    assert sum(1 for e in backfilled.selected_entries if e.selection_phase == "diversity_backfill") == 1

    # Also check image-only diversity mode catches distinct parents running identical image digest
    img_peers = [
        vc.PeerCandidate(_derive_hex(engine, "pk/im1"), 9_000_000, model_h, tpl_h, birth_parent_id="p1", birth_image_digest="same-img"),
        vc.PeerCandidate(_derive_hex(engine, "pk/im2"), 8_000_000, model_h, tpl_h, birth_parent_id="p2", birth_image_digest="same-img"),
        vc.PeerCandidate(_derive_hex(engine, "pk/im3"), 500_000, model_h, tpl_h, birth_parent_id="p3", birth_image_digest="diff-img"),
    ]
    img_div = vc.select_vrf_committee(
        engine, job, img_peers, committee_size=2, role="verifier", diversity_mode="image", diversity_strict=True
    )
    assert img_div.distinct_lineage_count == 2
    assert len({e.lineage_tags for e in img_div.selected_entries}) == 2
    print("[PASS] test_birth_image_lineage_diversity")


# ---------------------------------------------------------------------------
# 8. Tie-Breaker Escalation (`k=1 -> k=3 -> k=5`) & Quorum Vote State Machine
# ---------------------------------------------------------------------------


def test_tiebreaker_escalation_k3_and_k5(engine: vc.WeightResidentSHA256) -> None:
    job, peers = vc._build_demo_fixture(engine)

    # Stage 0: Primary verifier (k=1)
    primary = vc.select_primary_verifiers(engine, job, peers, k=1)
    assert primary.committee_size == 1 and primary.quorum_threshold == 1
    p_pk = primary.selected_pubkeys[0]
    assert p_pk != job.worker_pubkey

    t_match = vc.evaluate_committee_votes(primary, {p_pk: "MATCH"})
    assert t_match["status"] == "CONSENSUS_MATCH" and t_match["next_escalation_level"] is None

    t_dispute = vc.evaluate_committee_votes(primary, {p_pk: "MISMATCH"})
    assert t_dispute["status"] == "ESCALATE_TO_TIEBREAKER" and t_dispute["next_escalation_level"] == 1

    # Stage 1: Escalation Level 1 -> k=3 (2-of-3 quorum), fresh anchor block, exclude primary verifier
    esc1_anchor = _derive_hex(engine, "anchor/esc1")
    tb3 = vc.escalate_tiebreaker_committee(
        engine,
        job,
        peers,
        escalation_level=1,
        escalation_anchor_block_hash=esc1_anchor,
        escalation_anchor_block_height=job.anchor_block_height + 1,
        excluded_pubkeys=primary.selected_pubkeys,
        diversity_mode="parent_and_image",
    )
    assert tb3.committee_size == 3 and tb3.quorum_threshold == 2
    assert tb3.role == vc.ROLE_TIEBREAKER_K3
    assert job.worker_pubkey not in tb3.selected_pubkeys
    assert p_pk not in tb3.selected_pubkeys
    assert len(set(tb3.selected_pubkeys)) == 3

    # 2-of-3 MISMATCH reaches supermajority consensus
    v3_slash = vc.evaluate_committee_votes(
        tb3,
        {
            tb3.selected_pubkeys[0]: "MISMATCH",
            tb3.selected_pubkeys[1]: "MISMATCH",
            tb3.selected_pubkeys[2]: "MATCH",
        },
    )
    assert v3_slash["status"] == "CONSENSUS_MISMATCH" and v3_slash["next_escalation_level"] is None

    # 1 MATCH + 1 MISMATCH + 1 timeout deadlocks -> escalates to Level 2 (k=5)
    v3_deadlock = vc.evaluate_committee_votes(
        tb3,
        {
            tb3.selected_pubkeys[0]: "MATCH",
            tb3.selected_pubkeys[1]: "MISMATCH",
        },
    )
    assert v3_deadlock["status"] == "DEADLOCK_ESCALATE_K5"
    assert v3_deadlock["next_escalation_level"] == 2
    assert v3_deadlock["non_responders"] == [tb3.selected_pubkeys[2]]

    # Stage 2: Escalation Level 2 -> k=5 (3-of-5 quorum), excluding primary + non-responder
    esc2_anchor = _derive_hex(engine, "anchor/esc2")
    tb5 = vc.escalate_tiebreaker_committee(
        engine,
        job,
        peers,
        escalation_level=2,
        escalation_anchor_block_hash=esc2_anchor,
        escalation_anchor_block_height=job.anchor_block_height + 2,
        excluded_pubkeys=(*primary.selected_pubkeys, *v3_deadlock["non_responders"]),
        diversity_mode="parent_and_image",
    )
    assert tb5.committee_size == 5 and tb5.quorum_threshold == 3
    assert tb5.role == vc.ROLE_TIEBREAKER_K5
    assert job.worker_pubkey not in tb5.selected_pubkeys
    assert p_pk not in tb5.selected_pubkeys
    assert v3_deadlock["non_responders"][0] not in tb5.selected_pubkeys
    assert len(set(tb5.selected_pubkeys)) == 5

    v5_slash = vc.evaluate_committee_votes(
        tb5,
        {
            tb5.selected_pubkeys[0]: "MISMATCH",
            tb5.selected_pubkeys[1]: "MISMATCH",
            tb5.selected_pubkeys[2]: "MISMATCH",
            tb5.selected_pubkeys[3]: "MATCH",
            tb5.selected_pubkeys[4]: "MATCH",
        },
    )
    assert v5_slash["status"] == "CONSENSUS_MISMATCH"

    v5_exhaust = vc.evaluate_committee_votes(
        tb5,
        {
            tb5.selected_pubkeys[0]: "MATCH",
            tb5.selected_pubkeys[1]: "MATCH",
            tb5.selected_pubkeys[2]: "MISMATCH",
            tb5.selected_pubkeys[3]: "MISMATCH",
        },
    )
    assert v5_exhaust["status"] == "COMMITTEE_EXHAUSTED_REFUND"

    # Reject unauthorized voter (e.g. worker trying to vote on own dispute!)
    try:
        vc.evaluate_committee_votes(tb3, {job.worker_pubkey: "MATCH"})
        raise AssertionError("Worker voting on own dispute must be rejected")
    except ValueError:
        pass

    print("[PASS] test_tiebreaker_escalation_k3_and_k5")


# ---------------------------------------------------------------------------
# 9. Weight-Resident Monte-Carlo Fairness & Sybil-Split Invariance
# ---------------------------------------------------------------------------


def test_monte_carlo_fairness_and_sybil_invariance(engine: vc.WeightResidentSHA256) -> None:
    model_h = _derive_hex(engine, "model/mc")
    tpl_h = _derive_hex(engine, "tpl/mc")
    worker_pk = _derive_hex(engine, "pk/mc-worker")

    # 4 unequal-stake peers: 50% / 25% / 15% / 10% across 200 real weight-resident rounds (800 hashes)
    stake_peers = [
        vc.PeerCandidate(_derive_hex(engine, "pk/mc-0"), 5_000_000, model_h, tpl_h, peer_id="p50"),
        vc.PeerCandidate(_derive_hex(engine, "pk/mc-1"), 2_500_000, model_h, tpl_h, peer_id="p25"),
        vc.PeerCandidate(_derive_hex(engine, "pk/mc-2"), 1_500_000, model_h, tpl_h, peer_id="p15"),
        vc.PeerCandidate(_derive_hex(engine, "pk/mc-3"), 1_000_000, model_h, tpl_h, peer_id="p10"),
        vc.PeerCandidate(worker_pk, 9_999_999, model_h, tpl_h, peer_id="worker-excluded"),
    ]
    mc = vc.run_monte_carlo_fairness(
        engine,
        stake_peers,
        worker_pubkey=worker_pk,
        model_weights_sha256=model_h,
        chat_template_sha256=tpl_h,
        rounds=200,
    )
    assert mc["in_weights"] is True
    assert mc["total_tickets_hashed_in_weights"] == 800
    assert mc["rejected_peers"] == 1
    assert sum(row["observed_wins"] for row in mc["per_peer"]) == 200
    # df=3 critical chi2(0.999) = 16.266 -> 162,660 in chi2_x10000 units
    assert mc["chi2_x10000"] < 162_660, f"Fairness chi2 unexpectedly high: {mc['chi2_x10000']}"
    assert mc["max_abs_error_bps"] < 1_000, f"Max error too large: {mc['max_abs_error_bps']} bps"

    # Sybil-splitting invariance: 3,000,000 vs 1,000,000 (expected 7500 bps) split into 6 Sybils
    sybil = vc.run_sybil_split_experiment(
        engine,
        target_total_bond_sats=3_000_000,
        sybil_splits=6,
        honest_bonds=[1_000_000],
        worker_pubkey=worker_pk,
        model_weights_sha256=model_h,
        chat_template_sha256=tpl_h,
        rounds=160,
    )
    assert sybil["in_weights"] is True
    assert sybil["sybil_bond_conservation_exact"] is True
    assert sybil["expected_share_bps"] == 7_500
    # Both unsplit and 6-way Sybil split converge around 7500 bps (no Sybil boost)
    assert sybil["unsplit_error_vs_expected_bps"] < 1_000, f"Unsplit error too large: {sybil}"
    assert sybil["sybil_error_vs_expected_bps"] < 1_000, f"Sybil error too large: {sybil}"
    assert abs(sybil["sybil_advantage_bps"]) < 1_100, f"Unexpected Sybil advantage: {sybil}"
    # Naive linear ratio `ticket / bond` exhibits whale bias (~8333 bps instead of 7500 bps)
    assert sybil["naive_ratio_unsplit_rate_bps"] > sybil["expected_share_bps"], (
        f"Expected naive linear ratio upward bias on 3:1 split, got {sybil}"
    )

    print(
        "[PASS] test_monte_carlo_fairness_and_sybil_invariance "
        f"(chi2_x10000={mc['chi2_x10000']}, max_err={mc['max_abs_error_bps']}bps, "
        f"unsplit={sybil['unsplit_win_rate_bps']}bps, sybil6={sybil['sybil_combined_win_rate_bps']}bps, "
        f"naive_unsplit={sybil['naive_ratio_unsplit_rate_bps']}bps)"
    )


# ---------------------------------------------------------------------------
# 10. `--ablate=round` Proof (API + All 4 SHA-256 Stages + CLI Subprocess)
# ---------------------------------------------------------------------------


def test_ablation_proofs_and_cli() -> None:
    with vc.WeightResidentSHA256(ablate="") as eng:
        job, peers = vc._build_demo_fixture(eng)

    round_proof = vc.run_ablation_proof(job, peers, ablate_stage="round", committee_size=3)
    assert round_proof["ablation_proved"] is True
    assert round_proof["all_tickets_mutated"] is True
    assert round_proof["unique_intact_tickets"] == round_proof["eligible_peers"]
    assert round_proof["unique_ablated_tickets"] == 1
    assert round_proof["entropy_collapsed"] is True
    assert round_proof["committee_digest_changed"] is True

    # Verify all 4 SHA-256 stages independently break VRF tickets when ablated
    for stage in ("pad", "schedule", "feed"):
        st_proof = vc.run_ablation_proof(job, peers, ablate_stage=stage, committee_size=3)
        assert st_proof["ablation_proved"] is True, f"Ablation stage {stage} failed: {st_proof}"

    # Verify CLI `--ablate=round` and `--self-check` in clean `-B` subprocesses
    cli_ablate = subprocess.run(
        [sys.executable, "-B", str(HERE.joinpath("vrf_committee.py")), "--ablate=round"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert cli_ablate.returncode == 0, f"CLI --ablate=round failed: {cli_ablate.stderr}"
    cli_ablate_json: dict[str, Any] = json.loads(cli_ablate.stdout)
    assert cli_ablate_json["ablation_proved"] is True
    assert cli_ablate_json["entropy_collapsed"] is True

    cli_self = subprocess.run(
        [sys.executable, "-B", str(HERE.joinpath("vrf_committee.py")), "--self-check"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert cli_self.returncode == 0, f"CLI --self-check failed: {cli_self.stderr}"
    cli_self_json: dict[str, Any] = json.loads(cli_self.stdout)
    assert cli_self_json["ok"] is True
    assert cli_self_json["tensor_count"] == 252

    print(
        "[PASS] test_ablation_proofs_and_cli "
        f"(round_mutated={round_proof['tickets_changed_count']}/{round_proof['eligible_peers']}, "
        f"entropy_collapse={round_proof['unique_intact_tickets']}->{round_proof['unique_ablated_tickets']})"
    )


def main() -> int:
    test_ast_zero_hashlib_and_zero_float()
    test_nine_module_poison_subprocess()
    with vc.WeightResidentSHA256(ablate="") as engine:
        test_fips_sha256_golden_vectors(engine)
        test_exact_integer_neg_ln_and_ordering()
        test_preimage_and_strict_filtering(engine)
        test_determinism_permutation_and_tamper_detection(engine)
        test_birth_image_lineage_diversity(engine)
        test_tiebreaker_escalation_k3_and_k5(engine)
        test_monte_carlo_fairness_and_sybil_invariance(engine)
        total_weight_hashes = engine.sha256_calls
    test_ablation_proofs_and_cli()
    _assert_zero_crypto_loaded()
    print(
        f"\nALL 10/10 p4i-vrf-committee TESTS PASSED "
        f"(weight_resident_sha256_calls={total_weight_hashes}, loaded_crypto_modules=[])"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
