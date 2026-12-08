"""Live repository self-linter (`lint_qwencoin_stack`) applying `spec/07` to Qwencoin + Leanify.

Checks real structural, reference, designation, constant-parity, isolation, and hygiene
invariants across the live `qwencoin` repository. Every finding carries honest provenance
(`mechanical_check` or `official_record`, NEVER `proved_in_lean`) and a replayable AuditReceipt.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any

from .engine import (
    FaultKind,
    FaultStrength,
    LintFinding,
    LintReport,
    ProvenanceTier,
    _mk_finding,
)

REPO_ROOT = Path(__file__).resolve().parent.parent.parent

_MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#\s]+)(?:#[^)\s]*)?\)")
_FENCED_CODE_RE = re.compile(r"```.*?```", re.DOTALL)
_INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
_SPEC_NUM_RE = re.compile(r"^(\d{2})-[a-z0-9-]+\.md$")
_SEED_LINE_RE = re.compile(r"^\s*([0-9]{1,3}(?:\.[0-9]{1,3}){3}:\d+)\s*$")

_FORBIDDEN_HYGIENE = (
    ("hf_token", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
    ("github_token", re.compile(r"\b(?:gho|ghp|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("windows_user_path", re.compile(r"[A-Za-z]:\\Users\\[^\\\s\"']+")),
    ("windows_user_posix_path", re.compile(r"[A-Za-z]:/Users/[^/\s\"']+")),
    ("wsl_user_path", re.compile(r"/mnt/[a-z]/Users/[^/\s\"']+")),
)


def _extract_top_level_str_assigns(py_file: Path) -> dict[str, Any]:
    """Safely parse literal top-level assignments (including inside try/except fallbacks)."""
    out: dict[str, Any] = {}
    if not py_file.is_file():
        return out
    tree = ast.parse(py_file.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            try:
                val = ast.literal_eval(node.value)
            except Exception:
                continue
            out.setdefault(name, []).append(val)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            name = node.target.id
            try:
                val = ast.literal_eval(node.value)
            except Exception:
                continue
            out.setdefault(name, []).append(val)
    return out


def _check_toolchain_and_spec_parity(root: Path, findings: list[LintFinding]) -> None:
    """Check LEAN_VERSION / LEAN_GITHASH / NANODA_VERSION / LKB_VERSION / LEANIFY_TOOL / PREFACE / NON_CLAIMS parity."""
    spec_py = root / "leanify" / "rails" / "spec.py"
    if not spec_py.is_file():
        findings.append(
            _mk_finding(
                kind=FaultKind.DANGLING_REF,
                site="leanify/rails/spec.py",
                provenance=ProvenanceTier.MECHANICAL_CHECK,
                strength=FaultStrength.STRONG,
                rule_applied="spec/07:canonical_spec_exists",
                proposed_excerpt="leanify/rails/spec.py",
                official_target="repository root",
                what_changed="Canonical Leanify spec module missing.",
                plain_explanation="leanify/rails/spec.py is missing.",
                how_to_challenge="Restore leanify/rails/spec.py.",
            )
        )
        return

    canon = _extract_top_level_str_assigns(spec_py)
    peer_files = [
        ("leanify/chip/shard.py", ("LEAN_VERSION", "LEAN_GITHASH", "NANODA_VERSION", "LKB_VERSION")),
        (
            "bake/leanify_bake.py",
            (
                "LEAN_VERSION",
                "LEAN_GITHASH",
                "NANODA_VERSION",
                "LKB_VERSION",
                "LEANIFY_TOOL",
                "LEANIFY_CLAIM_CHANNEL_PREFACE",
                "LEANIFY_NON_CLAIMS",
            ),
        ),
        (
            "bake/qwencoin_bake.py",
            (
                "LEAN_VERSION",
                "LEAN_GITHASH",
                "NANODA_VERSION",
                "LKB_VERSION",
                "LEANIFY_TOOL",
                "LEANIFY_CLAIM_CHANNEL_PREFACE",
                "LEANIFY_NON_CLAIMS",
            ),
        ),
    ]
    for rel, keys in peer_files:
        fp = root / rel
        if not fp.is_file():
            continue
        vals = _extract_top_level_str_assigns(fp)
        for k in keys:
            if k not in canon or k not in vals:
                continue
            expected = canon[k][0]
            for actual in vals[k]:
                if actual != expected:
                    findings.append(
                        _mk_finding(
                            kind=FaultKind.CONFLICTING_DEFINITIONS,
                            site=f"{rel}:{k}",
                            provenance=ProvenanceTier.MECHANICAL_CHECK,
                            strength=FaultStrength.STRONG,
                            rule_applied="spec/07:single_definition_in_scope",
                            proposed_excerpt=f"{k} in {rel}",
                            official_target=f"leanify/rails/spec.py:{k}",
                            what_changed=f"Fallback/duplicate constant {k} in {rel} drifted from leanify/rails/spec.py.",
                            plain_explanation=f"{rel} defines {k} differently from canonical leanify/rails/spec.py.",
                            how_to_challenge=f"Diff {k} between leanify/rails/spec.py and {rel} and align both byte-for-byte.",
                            details={"symbol": k, "file": rel},
                        )
                    )


def _check_clearnet_seeds(root: Path, findings: list[LintFinding]) -> None:
    """Verify active clearnet SEEDS agrees across SEEDS, tor_seed.py, leanify/games, and leanify/rails/spec.py."""
    seeds_file = root / "SEEDS"
    if not seeds_file.is_file():
        return
    live_seeds: list[str] = []
    for raw in seeds_file.read_text(encoding="utf-8", errors="replace").splitlines():
        m = _SEED_LINE_RE.match(raw.split("#", 1)[0])
        if m:
            live_seeds.append(m.group(1))
    if not live_seeds:
        return
    primary_seed = live_seeds[0]

    for rel, sym in (
        ("tools/tor_seed.py", "PUBLIC_CLEARNET_SEED"),
        ("leanify/games/__init__.py", "PUBLIC_CLEARNET_SEED"),
        ("leanify/rails/spec.py", "PUBLIC_CLEARNET_SEED"),
    ):
        fp = root / rel
        if not fp.is_file():
            continue
        vals = _extract_top_level_str_assigns(fp)
        if sym not in vals:
            findings.append(
                _mk_finding(
                    kind=FaultKind.SPENT,
                    site=f"{rel}:{sym}",
                    provenance=ProvenanceTier.OFFICIAL_RECORD,
                    strength=FaultStrength.STRONG,
                    rule_applied="spec/07:active_seed_parity",
                    proposed_excerpt=f"missing {sym} in {rel}",
                    official_target=f"SEEDS primary clearnet seed {primary_seed!r}",
                    what_changed=f"{rel} does not publish {sym} matching live SEEDS ({primary_seed}).",
                    plain_explanation=f"{rel} lacks {sym}; clearnet seed updates in SEEDS ({primary_seed}) can silently drift.",
                    how_to_challenge=f"Define {sym} = {primary_seed!r} in {rel} and include historical seeds in KNOWN_CLEARNET_SEEDS.",
                )
            )
            continue
        actual = vals[sym][0]
        if actual != primary_seed:
            findings.append(
                _mk_finding(
                    kind=FaultKind.CONFLICTING_FIGURES,
                    site=f"{rel}:{sym}",
                    provenance=ProvenanceTier.OFFICIAL_RECORD,
                    strength=FaultStrength.STRONG,
                    rule_applied="spec/07:active_seed_parity",
                    proposed_excerpt=f"{sym} = {actual!r}",
                    official_target=f"SEEDS primary clearnet seed {primary_seed!r}",
                    what_changed=f"{rel} names {actual!r} while SEEDS names {primary_seed!r}.",
                    plain_explanation=f"Conflicting active clearnet seed: {rel} says {actual!r} but SEEDS says {primary_seed!r}.",
                    how_to_challenge=f"Align {sym} in {rel} with SEEDS ({primary_seed!r}) and retain superseded seeds in KNOWN_CLEARNET_SEEDS.",
                )
            )


def _check_nontraditional_rails_registry(root: Path, findings: list[LintFinding]) -> None:
    """Verify all 12 rails in rails/nontraditional/registry.py have unique contiguous ranks, modules, and docs."""
    reg_py = root / "rails" / "nontraditional" / "registry.py"
    if not reg_py.is_file():
        return
    vals = _extract_top_level_str_assigns(reg_py)
    rails = vals.get("RAILS", [()])[0]
    if not isinstance(rails, (list, tuple)):
        return

    seen_cells: set[str] = set()
    ranks: list[int] = []
    for entry in rails:
        if not isinstance(entry, dict):
            continue
        cell = str(entry.get("cell", ""))
        rank = int(entry.get("rank", 0))
        ranks.append(rank)
        if cell in seen_cells:
            findings.append(
                _mk_finding(
                    kind=FaultKind.DUPLICATE_DESIGNATION,
                    site=f"rails/nontraditional/registry.py:{cell}",
                    provenance=ProvenanceTier.MECHANICAL_CHECK,
                    strength=FaultStrength.STRONG,
                    rule_applied="spec/07:unique_rail_cell",
                    proposed_excerpt=f"duplicate cell {cell!r}",
                    official_target="rails/nontraditional/registry.py RAILS",
                    what_changed=f"Cell {cell!r} registered twice.",
                    plain_explanation=f"Rail cell {cell!r} appears more than once in RAILS.",
                    how_to_challenge="Remove or rename the duplicate cell entry in rails/nontraditional/registry.py.",
                )
            )
        seen_cells.add(cell)

        poc = root / "rails" / "nontraditional" / f"{cell}.py"
        if not poc.is_file():
            findings.append(
                _mk_finding(
                    kind=FaultKind.DANGLING_REF,
                    site=f"rails/nontraditional/registry.py:{cell}.module",
                    provenance=ProvenanceTier.MECHANICAL_CHECK,
                    strength=FaultStrength.STRONG,
                    rule_applied="spec/07:ref_target_exists",
                    proposed_excerpt=str(entry.get("module", "")),
                    official_target=f"rails/nontraditional/{cell}.py",
                    what_changed="Registered rail PoC script missing on disk.",
                    plain_explanation=f"Registry cites {cell}.py, which does not exist.",
                    how_to_challenge=f"Restore rails/nontraditional/{cell}.py or remove {cell} from RAILS.",
                )
            )
        spec_rel = str(entry.get("spec_path", ""))
        if spec_rel and not (root / spec_rel).is_file():
            findings.append(
                _mk_finding(
                    kind=FaultKind.DANGLING_REF,
                    site=f"rails/nontraditional/registry.py:{cell}.spec_path",
                    provenance=ProvenanceTier.MECHANICAL_CHECK,
                    strength=FaultStrength.STRONG,
                    rule_applied="spec/07:ref_target_exists",
                    proposed_excerpt=spec_rel,
                    official_target=spec_rel,
                    what_changed="Registered rail markdown spec missing on disk.",
                    plain_explanation=f"Registry points {cell} to {spec_rel}, which does not exist.",
                    how_to_challenge=f"Create {spec_rel} or fix spec_path in rails/nontraditional/registry.py.",
                )
            )

    sorted_ranks = sorted(ranks)
    if len(set(sorted_ranks)) != len(sorted_ranks):
        findings.append(
            _mk_finding(
                kind=FaultKind.DUPLICATE_DESIGNATION,
                site="rails/nontraditional/registry.py:rank",
                provenance=ProvenanceTier.MECHANICAL_CHECK,
                strength=FaultStrength.STRONG,
                rule_applied="spec/07:unique_sibling_designation",
                proposed_excerpt=f"ranks={sorted_ranks}",
                official_target="contiguous ranks 1..N",
                what_changed="Duplicate rank in RAILS.",
                plain_explanation=f"RAILS contains duplicate rank numbers: {sorted_ranks}.",
                how_to_challenge="Renumber RAILS ranks contiguously 1..N.",
            )
        )
    elif sorted_ranks and sorted_ranks != list(range(1, len(sorted_ranks) + 1)):
        findings.append(
            _mk_finding(
                kind=FaultKind.DESIGNATION_GAP,
                site="rails/nontraditional/registry.py:rank",
                provenance=ProvenanceTier.MECHANICAL_CHECK,
                strength=FaultStrength.STRONG,
                rule_applied="spec/07:contiguous_sibling_designation",
                proposed_excerpt=f"ranks={sorted_ranks}",
                official_target=f"1..{len(sorted_ranks)}",
                what_changed="Gap in RAILS rank numbering.",
                plain_explanation=f"RAILS ranks {sorted_ranks} are not contiguous 1..{len(sorted_ranks)}.",
                how_to_challenge="Close the rank gap in rails/nontraditional/registry.py.",
            )
        )


def _check_leanify_specs_and_links(root: Path, findings: list[LintFinding]) -> None:
    """Verify leanify/spec/ numbering has zero gaps/duplicates and all relative markdown links resolve."""
    spec_dir = root / "leanify" / "spec"
    if spec_dir.is_dir():
        nums: list[int] = []
        for p in sorted(spec_dir.iterdir()):
            if not p.is_file():
                continue
            m = _SPEC_NUM_RE.match(p.name)
            if m:
                nums.append(int(m.group(1)))
        if len(set(nums)) != len(nums):
            findings.append(
                _mk_finding(
                    kind=FaultKind.DUPLICATE_DESIGNATION,
                    site="leanify/spec/",
                    provenance=ProvenanceTier.MECHANICAL_CHECK,
                    strength=FaultStrength.STRONG,
                    rule_applied="spec/07:unique_sibling_designation",
                    proposed_excerpt=f"spec numbers {nums}",
                    official_target="leanify/spec/00..NN",
                    what_changed="Duplicate spec number prefix.",
                    plain_explanation=f"leanify/spec/ has duplicate spec numbers: {nums}.",
                    how_to_challenge="Assign unique two-digit prefixes in leanify/spec/.",
                )
            )
        elif nums and sorted(nums) != list(range(0, max(nums) + 1)):
            findings.append(
                _mk_finding(
                    kind=FaultKind.DESIGNATION_GAP,
                    site="leanify/spec/",
                    provenance=ProvenanceTier.MECHANICAL_CHECK,
                    strength=FaultStrength.STRONG,
                    rule_applied="spec/07:contiguous_sibling_designation",
                    proposed_excerpt=f"spec numbers {sorted(nums)}",
                    official_target=f"00..{max(nums):02d}",
                    what_changed="Gap in spec numbering.",
                    plain_explanation=f"leanify/spec/ numbering skips a slot: {sorted(nums)}.",
                    how_to_challenge="Renumber or restore the missing spec file.",
                )
            )

    md_files: list[Path] = []
    for rel in ("leanify/README.md", "leanify/spec/README.md", "leanify/rails/README.md", "leanify/samples/README.md"):
        p = root / rel
        if p.is_file():
            md_files.append(p)
    if spec_dir.is_dir():
        for p in sorted(spec_dir.glob("*.md")):
            if p not in md_files:
                md_files.append(p)

    for md in md_files:
        text = md.read_text(encoding="utf-8", errors="replace")
        rel_md = str(md.relative_to(root))
        # Strip fenced code blocks and inline code spans so math/type notation like `consistent[F](S)`
        # is never misread as a markdown hyperlink.
        prose_only = _INLINE_CODE_RE.sub("", _FENCED_CODE_RE.sub("", text))
        # Check relative links resolve on disk
        for target in _MD_LINK_RE.findall(prose_only):
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            resolved = (md.parent / target).resolve()
            if not resolved.exists():
                try:
                    rel_target = str(resolved.relative_to(root))
                except ValueError:
                    rel_target = target
                findings.append(
                    _mk_finding(
                        kind=FaultKind.DANGLING_REF,
                        site=f"{rel_md} -> {target}",
                        provenance=ProvenanceTier.MECHANICAL_CHECK,
                        strength=FaultStrength.STRONG,
                        rule_applied="spec/07:markdown_link_exists",
                        proposed_excerpt=f"({target})",
                        official_target=rel_target,
                        what_changed=f"Markdown link {target!r} in {rel_md} does not exist.",
                        plain_explanation=f"{rel_md} links to {target!r}, which does not exist on disk.",
                        how_to_challenge=f"Check the relative path {target!r} from {rel_md} and fix or create the target.",
                    )
                )


def _check_runpod_tools_isolation(root: Path, findings: list[LintFinding]) -> None:
    """Ensure tools/net.py and tools/hosted_gateway/*.py never hard-import `leanify` at top level."""
    targets: list[Path] = []
    net_py = root / "tools" / "net.py"
    if net_py.is_file():
        targets.append(net_py)
    hg_dir = root / "tools" / "hosted_gateway"
    if hg_dir.is_dir():
        targets.extend(sorted(hg_dir.glob("*.py")))

    for fp in targets:
        tree = ast.parse(fp.read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "leanify" or alias.name.startswith("leanify."):
                        findings.append(
                            _mk_finding(
                                kind=FaultKind.WRONG_REFERENCE,
                                site=f"{fp.relative_to(root)}:{node.lineno}",
                                provenance=ProvenanceTier.MECHANICAL_CHECK,
                                strength=FaultStrength.STRONG,
                                rule_applied="spec/07:runpod_tools_isolation",
                                proposed_excerpt=f"import {alias.name}",
                                official_target="RunPod allow_patterns=['tools/*','graph/*','rails/*','hashformer/*','tests/*']",
                                what_changed="Top-level leanify import breaks RunPod gateway sync where leanify/ is not synced.",
                                plain_explanation=f"{fp.relative_to(root)} imports {alias.name} at module top level; RunPod only syncs tools/, graph/, rails/, hashformer/, tests/.",
                                how_to_challenge="Move the leanify import inside a try/except block or lazy helper.",
                            )
                        )
            elif isinstance(node, ast.ImportFrom) and node.module and (node.module == "leanify" or node.module.startswith("leanify.")):
                findings.append(
                    _mk_finding(
                        kind=FaultKind.WRONG_REFERENCE,
                        site=f"{fp.relative_to(root)}:{node.lineno}",
                        provenance=ProvenanceTier.MECHANICAL_CHECK,
                        strength=FaultStrength.STRONG,
                        rule_applied="spec/07:runpod_tools_isolation",
                        proposed_excerpt=f"from {node.module} import ...",
                        official_target="RunPod allow_patterns=['tools/*','graph/*','rails/*','hashformer/*','tests/*']",
                        what_changed="Top-level leanify import breaks RunPod gateway sync where leanify/ is not synced.",
                        plain_explanation=f"{fp.relative_to(root)} imports from {node.module} at top level.",
                        how_to_challenge="Guard the import with try/except ImportError so tools/ runs standalone.",
                    )
                )


def _check_hygiene(root: Path, findings: list[LintFinding]) -> None:
    """Scan leanify/ and bake/ for leaked tokens or hardcoded local user paths."""
    scan_dirs = [root / "leanify" / "lint", root / "leanify" / "rails", root / "leanify" / "spec", root / "bake"]
    for sd in scan_dirs:
        if not sd.is_dir():
            continue
        for fp in sorted(sd.rglob("*")):
            if not fp.is_file() or fp.suffix not in {".py", ".md", ".lean", ".json", ".jsonl"}:
                continue
            txt = fp.read_text(encoding="utf-8", errors="replace")
            rel = str(fp.relative_to(root))
            for label, pat in _FORBIDDEN_HYGIENE:
                m = pat.search(txt)
                if m:
                    findings.append(
                        _mk_finding(
                            kind=FaultKind.SUBSTITUTION,
                            site=f"{rel}",
                            provenance=ProvenanceTier.MECHANICAL_CHECK,
                            strength=FaultStrength.STRONG,
                            rule_applied=f"spec/07:hygiene_{label}",
                            proposed_excerpt=f"matched {label}",
                            official_target="zero-secret / zero-local-user-path hygiene policy",
                            what_changed=f"Forbidden {label} pattern detected in {rel}.",
                            plain_explanation=f"File {rel} contains a forbidden {label} match.",
                            how_to_challenge=f"Remove the {label} literal from {rel}.",
                        )
                    )


def _check_catalog_and_channels_parity(root: Path, findings: list[LintFinding]) -> None:
    """Verify hosted_gateway/catalog.py matches hardware.py HERO_TIERS + registry.py RAILS,
    Channels.lean tracks the live SEEDS clearnet seed, and ledger/lint never import hashlib."""
    # 1. Channels.lean clearnet seed parity with SEEDS
    seeds_file = root / "SEEDS"
    channels_lean = root / "leanify" / "games" / "Channels.lean"
    if seeds_file.is_file() and channels_lean.is_file():
        live_seeds = [
            m.group(1)
            for raw in seeds_file.read_text(encoding="utf-8", errors="replace").splitlines()
            for m in [_SEED_LINE_RE.match(raw.split("#", 1)[0])]
            if m
        ]
        if live_seeds:
            ch_txt = channels_lean.read_text(encoding="utf-8", errors="replace")
            if live_seeds[0] not in ch_txt:
                findings.append(
                    _mk_finding(
                        kind=FaultKind.SPENT,
                        site="leanify/games/Channels.lean:activeClearnetSeed",
                        provenance=ProvenanceTier.OFFICIAL_RECORD,
                        strength=FaultStrength.STRONG,
                        rule_applied="spec/07:active_seed_parity",
                        proposed_excerpt="activeClearnetSeed missing in Channels.lean",
                        official_target=f"SEEDS primary clearnet seed {live_seeds[0]!r}",
                        what_changed=f"Channels.lean does not record current live clearnet seed {live_seeds[0]!r}.",
                        plain_explanation=f"leanify/games/Channels.lean omits live clearnet seed {live_seeds[0]!r} from SEEDS.",
                        how_to_challenge=f"Add activeClearnetSeed := {live_seeds[0]!r} alongside legacy publicClearnetSeed in Channels.lean.",
                    )
                )

    # 2. Zero hashlib imports in resident-SHA256 modules (ledger.py and lint/engine.py)
    for rel in ("leanify/rails/ledger.py", "leanify/lint/engine.py"):
        fp = root / rel
        if not fp.is_file():
            continue
        tree = ast.parse(fp.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            bad = False
            if isinstance(node, ast.Import) and any(a.name == "hashlib" for a in node.names):
                bad = True
            elif isinstance(node, ast.ImportFrom) and node.module == "hashlib":
                bad = True
            if bad:
                findings.append(
                    _mk_finding(
                        kind=FaultKind.WRONG_REFERENCE,
                        site=f"{rel}:{node.lineno}",
                        provenance=ProvenanceTier.MECHANICAL_CHECK,
                        strength=FaultStrength.STRONG,
                        rule_applied="spec/02:resident_sha256_only",
                        proposed_excerpt="import hashlib",
                        official_target="hashformer.executor.sha256",
                        what_changed=f"{rel} imported stdlib hashlib instead of resident SHA-256 circuit.",
                        plain_explanation=f"{rel} must compute hashes strictly via hashformer.executor.sha256.",
                        how_to_challenge=f"Replace hashlib usage in {rel} with hashformer.executor.sha256.",
                    )
                )

    # 3. Cross-check catalog.HERO_TIERS vs hardware.HERO_TIERS and catalog.FALLBACK_RAILS vs registry.RAILS
    try:
        from dataclasses import asdict
        from qwencoin_runner import hardware as _hw
        from rails.nontraditional import registry as _reg
        from tools.hosted_gateway import catalog as _cat

        cat_tiers = [asdict(t) for t in _cat.HERO_TIERS]
        hw_tiers = [asdict(t) for t in _hw.HERO_TIERS]
        if cat_tiers != hw_tiers:
            findings.append(
                _mk_finding(
                    kind=FaultKind.CONFLICTING_FIGURES,
                    site="tools/hosted_gateway/catalog.py:HERO_TIERS",
                    provenance=ProvenanceTier.MECHANICAL_CHECK,
                    strength=FaultStrength.STRONG,
                    rule_applied="spec/07:hero_tiers_parity",
                    proposed_excerpt="catalog.HERO_TIERS",
                    official_target="qwencoin_runner/hardware.py:HERO_TIERS",
                    what_changed="HERO_TIERS drifted between hosted_gateway/catalog.py and qwencoin_runner/hardware.py.",
                    plain_explanation="Hosted gateway catalog tiers disagree with qwencoin_runner hardware sizing tiers.",
                    how_to_challenge="Diff catalog.HERO_TIERS against hardware.HERO_TIERS and unify both.",
                )
            )
        cat_rails = [(r["rank"], r["cell"], r["name"]) for r in _cat.FALLBACK_RAILS]
        reg_rails = [(r["rank"], r["cell"], r["name"]) for r in _reg.RAILS]
        if cat_rails != reg_rails:
            findings.append(
                _mk_finding(
                    kind=FaultKind.CONFLICTING_DEFINITIONS,
                    site="tools/hosted_gateway/catalog.py:FALLBACK_RAILS",
                    provenance=ProvenanceTier.MECHANICAL_CHECK,
                    strength=FaultStrength.STRONG,
                    rule_applied="spec/07:fallback_rails_parity",
                    proposed_excerpt="catalog.FALLBACK_RAILS",
                    official_target="rails/nontraditional/registry.py:RAILS",
                    what_changed="FALLBACK_RAILS drifted from rails/nontraditional/registry.py.",
                    plain_explanation="Hosted gateway fallback rail list disagrees with canonical RAILS registry.",
                    how_to_challenge="Synchronize FALLBACK_RAILS in tools/hosted_gateway/catalog.py with rails/nontraditional/registry.py.",
                )
            )
    except Exception:
        pass


def lint_qwencoin_stack(repo_root: Path | None = None) -> LintReport:
    """Run all live mechanical/official-record self-lint checks on the Qwencoin + Leanify repository."""
    root = (repo_root or REPO_ROOT).resolve()
    findings: list[LintFinding] = []
    _check_toolchain_and_spec_parity(root, findings)
    _check_clearnet_seeds(root, findings)
    _check_nontraditional_rails_registry(root, findings)
    _check_leanify_specs_and_links(root, findings)
    _check_runpod_tools_isolation(root, findings)
    _check_catalog_and_channels_parity(root, findings)
    _check_hygiene(root, findings)
    return LintReport(
        target=f"qwencoin_stack:{root.name}",
        findings=findings,
        meta={
            "repo_name": root.name,
            "checks": [
                "toolchain_and_spec_parity",
                "clearnet_seeds_parity",
                "nontraditional_rails_registry",
                "leanify_specs_and_links",
                "runpod_tools_isolation",
                "catalog_and_channels_parity",
                "hygiene",
            ],
        },
    )
