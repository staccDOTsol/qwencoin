"""Full fork kit & distribution generator ("everything else generated").

Given a validated Fork Descriptor (legacy hashfun v3 `launches/*.json` OR Fork
Descriptor v2), deterministically generates a complete, self-contained fork
release kit directory containing:
  1. 4-platform node builds + deterministic SHA256SUMS (`build/`, `.github/workflows/release-fork.yml`)
  2. One-command cross-platform installer (`install.sh`) verifying SHA256SUMS, descriptor hash, package pin, and anchors
  3. Fork-specific `ord` configuration, genesis/chain-params patch, and launcher (`ord/`)
  4. Self-contained explorer & pages server + static dark/monospaced index exposing all stable routes (`pages/`)
  5. Public seed node bundle: `fork.conf`, `Dockerfile`, `systemd` unit, `run-seed.sh` (`seed/`)
  6. Self-verifying `MANIFEST.json`, `SHA256SUMS`, and `verify_kit(kit_dir)` tamper detector

Python 3.10+ standard library ONLY. Mining is strictly OFF by default everywhere.
"""
from __future__ import annotations

import ast
import configparser
import copy
import hashlib
import json
import os
import re
import struct
from pathlib import Path
from typing import Any

from . import base, links
from .templates import build as tpl_build
from .templates import install as tpl_install
from .templates import ord_kit as tpl_ord
from .templates import pages as tpl_pages
from .templates import seed as tpl_seed

PLATFORMS: tuple[str, ...] = (
    "linux-x86_64",
    "linux-aarch64",
    "darwin-arm64",
    "windows-x86_64",
)

DEFAULT_INQUISITION_VERSION = "29.4"
DEFAULT_INQUISITION_OPCODES: tuple[str, ...] = (
    "OP_CTV",
    "OP_CSFS",
    "OP_CAT",
    "OP_APO",
    "OP_INTERNALKEY",
    "OP_TXHASH",
    "OP_TEMPLATEHASH",
)
RESERVED_HRPS: frozenset[str] = frozenset(
    {"bc", "tb", "bcrt", "ltc", "tltc", "rltc", "nc", "tn", "ncrt"}
)
REQUIRED_ROUTES: tuple[str, ...] = tpl_pages.STABLE_ROUTES

# Case-insensitive forbidden mining / auto-approval / premint keys.
FORBIDDEN_TRUTHY_KEYS: frozenset[str] = frozenset(
    {
        "mine",
        "gen",
        "arm_mining",
        "auto_approve",
        "auto_mine",
        "start_mining",
        "mining_enabled",
        "auto_start",
        "enable_mining",
    }
)
FORBIDDEN_PREMINT_KEYS: frozenset[str] = frozenset({"premint", "premine", "initial_premint"})

# Strict soft-fork delta allowlist matching sdk/qwfork/enforce.py (never allow arbitrary src/*.cpp).
ALLOWLISTED_DELTA_FILES: frozenset[str] = frozenset(
    {
        "fork-delta-manifest.json",
        "src/kernel/fork_params_generated.h",
        "src/script/op_success_fork_slots.h",
    }
)

_FORBIDDEN_DELTA_HUNK_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"\b(CheckProofOfWork|CheckBlockProofOfWork|CheckBlockHeader|ContextualCheckBlockHeader)\b"),
        "proof-of-work verification bypass attempt",
    ),
    (
        re.compile(
            r"\b(VerifyScript|EvalScript|CheckSignatureEncoding|VerifyWitnessProgram|"
            r"VerifyTaprootCommitment|CheckSchnorrSignature|secp256k1_schnorrsig_verify|"
            r"secp256k1_ecdsa_verify|CheckECDSASignature)\b"
        ),
        "signature or Taproot verification modification",
    ),
    (
        re.compile(r"\b(MAX_MONEY|GetBlockSubsidy|MoneyRange|nSubsidy)\b.*(=|<<|>>|\*|\+)|#\s*(define|undef)\s+MAX_MONEY\b"),
        "inflation/supply-cap consensus modification",
    ),
    (
        re.compile(r"\b(__asm__|asm\s*\(|__attribute__|extern\s+\"C\"|return\s+true\s*;)"),
        "forbidden low-level/bypass construct in delta hunk",
    ),
    (
        re.compile(
            r"\bFORK_MINING_DEFAULT_ENABLED\s*=(?!=)\s*true\b|"
            r'\bmining_enabled"?\s*[:=](?!=)\s*true\b',
            re.IGNORECASE,
        ),
        "mining enabled by default violation in delta",
    ),
)

TICKER_RE = re.compile(r"^[A-Z0-9]{2,10}$")
HRP_RE = re.compile(r"^[a-z0-9]{2,16}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX160_RE = re.compile(r"^[0-9a-f]{160}$")
HEX8_RE = re.compile(r"^[0-9a-f]{8}$")
SHA256_LINE_RE = re.compile(r"^([0-9a-f]{64})  ([^\s].*)$")
HUNK_HDR_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


class GenerationError(RuntimeError):
    """Raised when a fork descriptor fails validation or kit generation fails closed."""


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _canonical_sha256(obj: Any) -> str:
    return hashlib.sha256(_canonical_json(obj).encode("utf-8")).hexdigest()


def _sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _header_hash(header_hex: str) -> str:
    return _sha256d(bytes.fromhex(header_hex))[::-1].hex()


def _varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def _push(data: bytes) -> bytes:
    n = len(data)
    if n < 0x4C:
        return bytes([n]) + data
    if n <= 0xFF:
        return bytes([0x4C, n]) + data
    if n <= 0xFFFF:
        return b"\x4d" + struct.pack("<H", n) + data
    return b"\x4e" + struct.pack("<I", n) + data


def _parse_bits(bits_val: Any) -> int:
    if isinstance(bits_val, int) and not isinstance(bits_val, bool):
        return bits_val
    if isinstance(bits_val, str):
        s = bits_val.strip().lower()
        return int(s, 16) if s.startswith("0x") else int(s, 16 if any(c in s for c in "abcdef") else 10)
    raise GenerationError(f"invalid pow_limit_bits: {bits_val!r}")


def _parse_hashfun_pkg(pkg_str: str) -> tuple[str, str, str]:
    parts = (pkg_str or "").split()
    if len(parts) != 3:
        raise GenerationError(f"base.hashfun_pkg must be '<repo> <version> <64-hex-sha256>', got {pkg_str!r}")
    repo, version, sha = parts
    if not HEX64_RE.fullmatch(sha.lower()):
        raise GenerationError(f"base.hashfun_pkg has invalid sha256: {sha!r}")
    return repo, version, sha.lower()


def _try_rules_module():
    try:
        from . import rules as _rules
        return _rules
    except ImportError:
        return None


def _try_enforce_module():
    try:
        from . import enforce as _enforce
        return _enforce
    except ImportError:
        return None


def _check_unified_diff_hunks(patch_text: str) -> list[str]:
    """Validate that every @@ -a,b +c,d @@ hunk header in a unified diff matches its actual line counts."""
    violations: list[str] = []
    lines = patch_text.splitlines()
    if not lines:
        return ["empty patch"]

    in_hunk = False
    expected_old = 0
    expected_new = 0
    actual_old = 0
    actual_new = 0
    hunk_header = ""
    hunk_count = 0

    def finish_hunk() -> None:
        nonlocal in_hunk
        if in_hunk:
            if actual_old != expected_old or actual_new != expected_new:
                violations.append(
                    f"corrupt hunk line counts for {hunk_header!r}: "
                    f"expected (-{expected_old}, +{expected_new}), got (-{actual_old}, +{actual_new})"
                )
            in_hunk = False

    for line in lines:
        if line.startswith("diff --git "):
            finish_hunk()
            continue
        if not in_hunk and line.startswith(("new file mode ", "deleted file mode ", "old mode ", "new mode ", "index ", "--- ", "+++ ")):
            continue
        m = HUNK_HDR_RE.match(line)
        if m:
            finish_hunk()
            expected_old = int(m.group(2)) if m.group(2) is not None else 1
            expected_new = int(m.group(4)) if m.group(4) is not None else 1
            actual_old = 0
            actual_new = 0
            hunk_header = line
            in_hunk = True
            hunk_count += 1
            continue
        if in_hunk:
            if line == r"\ No newline at end of file":
                continue
            if line.startswith(" "):
                actual_old += 1
                actual_new += 1
            elif line.startswith("-"):
                actual_old += 1
            elif line.startswith("+"):
                actual_new += 1
            else:
                violations.append(f"unexpected line inside unified diff hunk {hunk_header!r}: {line[:60]!r}")
                in_hunk = False

    finish_hunk()
    if hunk_count == 0:
        violations.append("patch contains zero unified diff hunks")
    return violations


def _check_delta_patch_safe(patch_text: str) -> list[str]:
    """Strict allowlist + unified-diff + consensus-pattern check for soft-fork delta patches."""
    violations: list[str] = []
    if not isinstance(patch_text, str) or not patch_text.strip():
        return ["delta patch is empty"]

    touched: set[str] = set()
    for line in patch_text.splitlines():
        if line.startswith(("GIT binary patch", "Binary files ", "rename from ", "rename to ", "copy from ", "copy to ", "new file mode 120000")):
            violations.append(f"forbidden diff directive: {line[:80]}")
            continue
        if line.startswith("diff --git "):
            parts = line.split()
            if len(parts) != 4 or not parts[2].startswith("a/") or not parts[3].startswith("b/"):
                violations.append(f"malformed diff header: {line[:80]}")
                continue
            p_a, p_b = parts[2][2:], parts[3][2:]
            for p in (p_a, p_b):
                if ".." in p.split("/") or p.startswith("/") or "\\" in p:
                    violations.append(f"path traversal or absolute path in delta: {p}")
                elif p not in ALLOWLISTED_DELTA_FILES:
                    violations.append(f"unauthorized file outside soft-fork allowlist: {p}")
                else:
                    touched.add(p)
        elif line.startswith(("--- ", "+++ ")):
            target = line[4:].split("\t", 1)[0].strip()
            if target == "/dev/null":
                continue
            if target.startswith(("a/", "b/")):
                target = target[2:]
            if ".." in target.split("/") or target.startswith("/") or "\\" in target:
                violations.append(f"path traversal or absolute path in delta: {target}")
            elif target not in ALLOWLISTED_DELTA_FILES:
                violations.append(f"unauthorized file outside soft-fork allowlist: {target}")
            else:
                touched.add(target)
        elif line.startswith(("+", "-")) and not line.startswith(("+++", "---")):
            body = line[1:]
            for pat, reason in _FORBIDDEN_DELTA_HUNK_PATTERNS:
                if pat.search(body):
                    violations.append(reason)

    if not touched:
        violations.append("delta patch touches no allowlisted soft-fork files")
    violations.extend(_check_unified_diff_hunks(patch_text))
    return violations


def _check_safety_invariants(raw: dict) -> None:
    """Fail closed on any mining-arming, auto-approval, or nonzero premint attempt (case-insensitive)."""
    def _scan_dict(obj: dict, prefix: str) -> None:
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in FORBIDDEN_TRUTHY_KEYS and v:
                raise GenerationError(f"forbidden flag {prefix}{k!r} cannot be truthy (mining is OFF by default)")
            if kl in FORBIDDEN_PREMINT_KEYS and v is not None:
                if isinstance(v, bool) or not isinstance(v, int) or v != 0:
                    raise GenerationError(f"{prefix}{k} must be 0, got {v!r}")

    _scan_dict(raw, "")

    for section_name in ("mining", "network", "pow", "issuance", "hashfun_launch"):
        sec = raw.get(section_name)
        if sec is None:
            continue
        if section_name == "mining":
            if not isinstance(sec, dict):
                raise GenerationError("descriptor.mining must be an object with enabled=false")
            for k, v in sec.items():
                if str(k).lower() in ("enabled", *FORBIDDEN_TRUTHY_KEYS) and v:
                    raise GenerationError(f"mining.{k} cannot be truthy (mining is OFF by default)")
        elif isinstance(sec, dict):
            _scan_dict(sec, f"{section_name}.")


def _is_legacy_launch(raw: dict) -> bool:
    return "sdk_version" not in raw and ("btc_anchor_header" in raw or raw.get("version") == 3)


def _validate_safe_name(name: str) -> None:
    if not name or len(name) > 80 or any(ord(c) < 32 for c in name):
        raise GenerationError(f"invalid fork name: {name!r}")
    # Reject shell command/parameter substitution metacharacters to prevent command injection.
    if "$(" in name or "${" in name or "`" in name:
        raise GenerationError(f"fork name contains forbidden shell substitution syntax: {name!r}")


def _normalize_descriptor(raw: dict) -> dict:
    """Normalize either a legacy hashfun v3 `launches/*.json` or Fork Descriptor v2 to canonical v2."""
    if not isinstance(raw, dict) or not raw:
        raise GenerationError("descriptor must be a non-empty JSON object")

    _check_safety_invariants(raw)

    pin_repo, pin_ver, pin_sha = base.pin()
    default_pkg = f"{pin_repo} {pin_ver} {pin_sha}"

    rules_mod = _try_rules_module()
    if rules_mod is not None and hasattr(rules_mod, "normalize_descriptor"):
        try:
            norm = copy.deepcopy(rules_mod.normalize_descriptor(raw))
        except Exception as exc:  # noqa: BLE001
            raise GenerationError(f"descriptor normalization failed: {exc}") from None
    elif _is_legacy_launch(raw):
        name = str(raw.get("name") or "").strip()
        ticker = str(raw.get("ticker") or "").strip().upper()
        hrp = str(raw.get("hrp") or ticker.lower()).strip().lower()
        meta_in = raw.get("metadata") if isinstance(raw.get("metadata"), dict) else {}
        purpose = str(meta_in.get("description") or raw.get("purpose") or "").strip()
        btc_hdr = str(raw.get("btc_anchor_header") or "").strip().lower()
        qwen_hdr = str(raw.get("qwen_anchor_header") or "").strip().lower()
        norm = {
            "sdk_version": 2,
            "name": name,
            "ticker": ticker,
            "hrp": hrp,
            "purpose": purpose,
            "base": {
                "inquisition_version": DEFAULT_INQUISITION_VERSION,
                "hashfun_pkg": default_pkg,
            },
            "pow": {
                "mode": "sha256d",
                "pow_limit_bits": str(raw.get("pow_limit_bits") or "0x1e0fffff"),
                "target_spacing": int(raw.get("target_spacing", 5)),
                "lwma_window": int(raw.get("lwma_window", 90)),
                "ftl": int(raw.get("ftl", 22)),
                "model_hash": None,
                "weight_sha256": None,
                "qwork_mode": None,
            },
            "issuance": {
                "mode": "fun_curve",
                "premint": 0,
                "creator_fee_bps": int(raw.get("creator_fee_bps", 0)),
                "initial_subsidy": None,
                "halving_interval": None,
                "max_supply": 2_100_000_000_000_000,
                "virtual_work": str(raw.get("virtual_work")) if raw.get("virtual_work") is not None else None,
                "virtual_tokens": int(raw["virtual_tokens"]) if raw.get("virtual_tokens") is not None else None,
                "graduation_tokens": int(raw["graduation_tokens"]) if raw.get("graduation_tokens") is not None else None,
                "tail_reward": int(raw["tail_reward"]) if raw.get("tail_reward") is not None else None,
                "tail_halving_interval": int(raw["tail_halving_interval"]) if raw.get("tail_halving_interval") is not None else None,
            },
            "opcodes": {
                "activation_height": 1,
                "inquisition": list(DEFAULT_INQUISITION_OPCODES),
                "op_success_slots": [],
            },
            "anchors": {
                "btc": {
                    "height": int(raw.get("btc_anchor_height", 0)),
                    "header": btc_hdr,
                    "period_time": int(raw.get("btc_anchor_period_time", 0)),
                    "confs": int(raw.get("btc_confs", 1)),
                    "regtest": bool(raw.get("btc_regtest", False)),
                },
                "qwen": {
                    "height": int(raw.get("qwen_anchor_height", 0)),
                    "header": qwen_hdr,
                    "period_time": int(raw.get("qwen_anchor_period_time", 0)),
                    "confs": int(raw.get("qwen_confs", 6)),
                    "regtest": bool(raw.get("qwen_regtest", False)),
                },
            },
            "network": {
                "p2p_port": int(raw["p2p_port"]) if raw.get("p2p_port") else None,
                "rpc_port": int(raw["rpc_port"]) if raw.get("rpc_port") else None,
                "magic": None,
                "seeds": list(raw.get("seeds") or []),
            },
            "mining": {"enabled": False},
            "covenants": ["bonds_and_vouches", "launches", "perps", "swaps", "pegs"],
            "metadata": {
                "description": purpose,
                "website": str(meta_in.get("website") or ""),
                "x": str(meta_in.get("x") or ""),
                "telegram": str(meta_in.get("telegram") or ""),
            },
            "hashfun_launch": dict(raw),
        }
    else:
        name = str(raw.get("name") or "").strip()
        ticker = str(raw.get("ticker") or "").strip().upper()
        hrp = str(raw.get("hrp") or ticker.lower()).strip().lower()
        meta_in = raw.get("metadata") if isinstance(raw.get("metadata"), dict) else {}
        purpose = str(raw.get("purpose") or meta_in.get("description") or "").strip()
        base_in = raw.get("base") if isinstance(raw.get("base"), dict) else {}
        pow_in = raw.get("pow") if isinstance(raw.get("pow"), dict) else {}
        iss_in = raw.get("issuance") if isinstance(raw.get("issuance"), dict) else {}
        op_in = raw.get("opcodes") if isinstance(raw.get("opcodes"), dict) else {}
        anc_in = raw.get("anchors") if isinstance(raw.get("anchors"), dict) else {}
        net_in = raw.get("network") if isinstance(raw.get("network"), dict) else {}
        btc_in = anc_in.get("btc") if isinstance(anc_in.get("btc"), dict) else {}
        qwen_in = anc_in.get("qwen") if isinstance(anc_in.get("qwen"), dict) else {}

        norm = {
            "sdk_version": int(raw.get("sdk_version", 2)),
            "name": name,
            "ticker": ticker,
            "hrp": hrp,
            "purpose": purpose,
            "base": {
                "inquisition_version": str(base_in.get("inquisition_version") or DEFAULT_INQUISITION_VERSION),
                "hashfun_pkg": str(base_in.get("hashfun_pkg") or default_pkg),
            },
            "pow": {
                "mode": str(pow_in.get("mode") or "sha256d"),
                "pow_limit_bits": str(pow_in.get("pow_limit_bits") or "0x1e0fffff"),
                "target_spacing": int(pow_in.get("target_spacing", 5)),
                "lwma_window": int(pow_in.get("lwma_window", 90)),
                "ftl": int(pow_in.get("ftl", 22)),
                "model_hash": pow_in.get("model_hash"),
                "weight_sha256": pow_in.get("weight_sha256"),
                "qwork_mode": pow_in.get("qwork_mode"),
            },
            "issuance": {
                "mode": str(iss_in.get("mode") or "fun_curve"),
                "premint": 0,
                "creator_fee_bps": int(iss_in.get("creator_fee_bps", 0)),
                "initial_subsidy": iss_in.get("initial_subsidy"),
                "halving_interval": iss_in.get("halving_interval"),
                "max_supply": int(iss_in.get("max_supply", 2_100_000_000_000_000)),
                "virtual_work": iss_in.get("virtual_work"),
                "virtual_tokens": iss_in.get("virtual_tokens"),
                "graduation_tokens": iss_in.get("graduation_tokens"),
                "tail_reward": iss_in.get("tail_reward"),
                "tail_halving_interval": iss_in.get("tail_halving_interval"),
            },
            "opcodes": {
                "activation_height": int(op_in.get("activation_height", 1)),
                "inquisition": list(
                    op_in["inquisition"] if "inquisition" in op_in else DEFAULT_INQUISITION_OPCODES
                ),
                "op_success_slots": list(op_in.get("op_success_slots") or []),
            },
            "anchors": {
                "btc": {
                    "height": int(btc_in.get("height", 0)),
                    "header": str(btc_in.get("header") or "").strip().lower(),
                    "period_time": int(btc_in.get("period_time", 0)),
                    "confs": int(btc_in.get("confs", 1)),
                    "regtest": bool(btc_in.get("regtest", False)),
                },
                "qwen": {
                    "height": int(qwen_in.get("height", 0)),
                    "header": str(qwen_in.get("header") or "").strip().lower(),
                    "period_time": int(qwen_in.get("period_time", 0)),
                    "confs": int(qwen_in.get("confs", 6)),
                    "regtest": bool(qwen_in.get("regtest", False)),
                },
            },
            "network": {
                "p2p_port": int(net_in["p2p_port"]) if net_in.get("p2p_port") else None,
                "rpc_port": int(net_in["rpc_port"]) if net_in.get("rpc_port") else None,
                "magic": str(net_in["magic"]).strip().lower() if net_in.get("magic") else None,
                "seeds": list(net_in.get("seeds") or []),
            },
            "mining": {"enabled": False},
            "covenants": list(raw.get("covenants") or ["bonds_and_vouches", "launches", "perps", "swaps", "pegs"]),
            "metadata": {
                "description": str(meta_in.get("description") or purpose),
                "website": str(meta_in.get("website") or ""),
                "x": str(meta_in.get("x") or ""),
                "telegram": str(meta_in.get("telegram") or ""),
            },
            "hashfun_launch": dict(raw.get("hashfun_launch") or {}),
        }

    # Strict validation on normalized descriptor (also run rules.validate_rules when present)
    _check_safety_invariants(norm)
    _validate_safe_name(str(norm.get("name") or ""))
    if not TICKER_RE.fullmatch(str(norm.get("ticker") or "")):
        raise GenerationError(f"invalid ticker {norm.get('ticker')!r}: must match [A-Z0-9]{{2,10}}")
    if not HRP_RE.fullmatch(str(norm.get("hrp") or "")) or norm["hrp"] in RESERVED_HRPS:
        raise GenerationError(f"invalid or reserved hrp: {norm.get('hrp')!r}")
    if norm["base"]["inquisition_version"] != DEFAULT_INQUISITION_VERSION:
        raise GenerationError(
            f"unsupported base.inquisition_version {norm['base']['inquisition_version']!r}: "
            f"must be pinned {DEFAULT_INQUISITION_VERSION!r}"
        )
    _, _, hf_sha = _parse_hashfun_pkg(norm["base"]["hashfun_pkg"])
    if hf_sha != pin_sha:
        raise GenerationError(f"refused unpinned hashfun_pkg sha256 {hf_sha}: expected pinned {pin_sha}")

    pow_mode = norm["pow"]["mode"]
    if pow_mode not in ("sha256d", "model_hash"):
        raise GenerationError(f"invalid pow.mode: {pow_mode!r}")
    if pow_mode == "model_hash":
        mh = str(norm["pow"].get("model_hash") or "").lower()
        wh = str(norm["pow"].get("weight_sha256") or "").lower()
        qm = str(norm["pow"].get("qwork_mode") or "").strip()
        if not HEX64_RE.fullmatch(mh) or not HEX64_RE.fullmatch(wh) or not qm:
            raise GenerationError("pow.mode='model_hash' requires 64-hex model_hash, 64-hex weight_sha256, and qwork_mode")
    _parse_bits(norm["pow"]["pow_limit_bits"])

    if norm["issuance"]["mode"] not in ("fun_curve", "schedule"):
        raise GenerationError(f"invalid issuance.mode: {norm['issuance']['mode']!r}")

    for leg in ("btc", "qwen"):
        anc = norm["anchors"][leg]
        if anc["height"] < 0 or anc["period_time"] < 0:
            raise GenerationError(f"{leg} anchor height/period_time must be non-negative")
        if not HEX160_RE.fullmatch(str(anc["header"]).lower()):
            raise GenerationError(f"{leg} anchor header must be 160-char lowercase hex (80 bytes)")

    for key in ("p2p_port", "rpc_port"):
        port_val = norm["network"].get(key)
        if port_val is not None and not (1024 <= int(port_val) <= 65535):
            raise GenerationError(f"network.{key} out of range 1024..65535: {port_val}")
    if norm["network"].get("magic") is not None and not HEX8_RE.fullmatch(str(norm["network"]["magic"]).lower()):
        raise GenerationError(f"network.magic must be 8-hex chars: {norm['network']['magic']!r}")

    for s in norm["network"].get("seeds") or []:
        if not isinstance(s, str) or any(c in s for c in "\n\r;&|`$'\"\\"):
            raise GenerationError(f"unsafe seed entry: {s!r}")

    if rules_mod is not None and hasattr(rules_mod, "validate_rules"):
        vres = rules_mod.validate_rules(raw)
        if not vres.get("ok"):
            raise GenerationError(f"descriptor failed rules validation: {'; '.join(vres.get('errors') or [])}")

    return norm


def _compute_hashfun_v3_identity(raw: dict) -> tuple[bytes, bytes, bytes] | None:
    """Compute exact hashfun Launch (launch_id, genesis_header_80, genesis_block_bytes) in pure stdlib."""
    required = (
        "version", "name", "ticker", "hrp", "pubkey_prefix", "script_prefix", "secret_prefix",
        "genesis_time", "pow_limit_bits", "target_spacing", "lwma_window", "ftl",
        "virtual_work", "virtual_tokens", "graduation_tokens", "tail_reward",
        "tail_halving_interval", "creator_script", "creator_fee_bps",
        "btc_anchor_height", "btc_anchor_header", "btc_anchor_period_time",
        "sats_num", "sats_shift", "sats_min_payment", "settle_deadline", "btc_confs",
        "creator_btc_script", "qwen_anchor_height", "qwen_anchor_header",
        "qwen_anchor_period_time", "qwen_num", "qwen_shift", "qwen_min_payment",
        "qwen_confs", "creator_qwen_script",
    )
    if not all(k in raw for k in required):
        return None
    try:
        u32 = lambda x: struct.pack("<I", int(x))
        vs = lambda b: _varint(len(b)) + b
        meta = bytes.fromhex(raw.get("meta") or ("00" * 32))
        if len(meta) != 32:
            return None
        canon = (
            b"hashfun-launch"
            + u32(raw["version"])
            + vs(str(raw["name"]).encode("utf-8"))
            + vs(str(raw["ticker"]).encode("utf-8"))
            + vs(str(raw["hrp"]).encode("utf-8"))
            + bytes([int(raw["pubkey_prefix"]), int(raw["script_prefix"]), int(raw["secret_prefix"])])
            + u32(raw["genesis_time"])
            + u32(_parse_bits(raw["pow_limit_bits"]))
            + u32(raw["target_spacing"])
            + u32(raw["lwma_window"])
            + u32(raw["ftl"])
            + int(raw["virtual_work"]).to_bytes(32, "big")
            + struct.pack("<q", int(raw["virtual_tokens"]))
            + struct.pack("<q", int(raw["graduation_tokens"]))
            + struct.pack("<q", int(raw["tail_reward"]))
            + u32(raw["tail_halving_interval"])
            + vs(bytes.fromhex(raw["creator_script"]))
            + struct.pack("<H", int(raw["creator_fee_bps"]))
            + bytes([1 if raw.get("test") else 0])
            + u32(raw["btc_anchor_height"])
            + bytes.fromhex(raw["btc_anchor_header"])
            + u32(raw["btc_anchor_period_time"])
            + struct.pack("<q", int(raw["sats_num"]))
            + u32(raw["sats_shift"])
            + struct.pack("<q", int(raw["sats_min_payment"]))
            + u32(raw["settle_deadline"])
            + u32(raw["btc_confs"])
            + vs(bytes.fromhex(raw["creator_btc_script"]))
            + bytes([1 if raw.get("btc_regtest") else 0])
            + u32(raw["qwen_anchor_height"])
            + bytes.fromhex(raw["qwen_anchor_header"])
            + u32(raw["qwen_anchor_period_time"])
            + struct.pack("<q", int(raw["qwen_num"]))
            + u32(raw["qwen_shift"])
            + struct.pack("<q", int(raw["qwen_min_payment"]))
            + u32(raw["qwen_confs"])
            + vs(bytes.fromhex(raw["creator_qwen_script"]))
            + bytes([1 if raw.get("qwen_regtest") else 0])
            + (meta if any(meta) else b"")
        )
        launch_id = _sha256d(canon)
        scriptsig = _push(launch_id)
        cb_tx = (
            struct.pack("<I", 1)
            + b"\x01"
            + (b"\x00" * 32)
            + struct.pack("<I", 0xFFFFFFFF)
            + _varint(len(scriptsig))
            + scriptsig
            + struct.pack("<I", 0xFFFFFFFF)
            + b"\x01"
            + struct.pack("<q", 0)
            + b"\x01\x6a"
            + struct.pack("<I", 0)
        )
        cb_txid = _sha256d(cb_tx)
        hdr = (
            struct.pack("<I", 1)
            + (b"\x00" * 32)
            + cb_txid
            + struct.pack("<III", int(raw["genesis_time"]), _parse_bits(raw["pow_limit_bits"]), int(raw.get("genesis_nonce", 0)))
        )
        block = hdr + b"\x01" + cb_tx
        return launch_id, hdr, block
    except (ValueError, TypeError, OverflowError):
        return None


def _build_synthetic_genesis(seed_id: bytes, genesis_time: int, pow_limit_bits: int) -> tuple[bytes, bytes]:
    """Build deterministic 80-byte genesis header + full genesis block for custom v2 descriptors."""
    scriptsig = _push(seed_id)
    cb_tx = (
        struct.pack("<I", 1)
        + b"\x01"
        + (b"\x00" * 32)
        + struct.pack("<I", 0xFFFFFFFF)
        + _varint(len(scriptsig))
        + scriptsig
        + struct.pack("<I", 0xFFFFFFFF)
        + b"\x01"
        + struct.pack("<q", 0)
        + b"\x01\x6a"
        + struct.pack("<I", 0)
    )
    cb_txid = _sha256d(cb_tx)
    hdr = (
        struct.pack("<I", 1)
        + (b"\x00" * 32)
        + cb_txid
        + struct.pack("<III", int(genesis_time), int(pow_limit_bits), 0)
    )
    return hdr, hdr + b"\x01" + cb_tx


def _prepare_context(
    descriptor: dict,
    *,
    rules: dict | None = None,
    delta: dict | None = None,
    interop_entry: dict | None = None,
) -> tuple[dict, dict, str, str, dict | None]:
    """Validate inputs and derive deterministic fork kit context without mutating canonical descriptor."""
    if isinstance(descriptor, (str, Path)):
        p = Path(descriptor)
        try:
            exists = p.is_file()
        except OSError:
            exists = False
        if not exists:
            raise GenerationError(f"descriptor file not found: {p}")
        try:
            descriptor = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            raise GenerationError(f"failed to read descriptor JSON: {exc}") from None

    if not isinstance(descriptor, dict):
        raise GenerationError("descriptor must be a dict (or path to a JSON file)")

    if rules is not None:
        if not isinstance(rules, dict):
            raise GenerationError("rules argument must be a dict")
        if rules.get("ok") is False:
            raise GenerationError(f"refused invalid rules result: {rules.get('errors') or 'ok=False'}")

    provided_patch: str | None = None
    provided_delta_hash: str | None = None
    if delta is not None:
        if not isinstance(delta, dict):
            raise GenerationError("delta argument must be a dict")
        if delta.get("ok") is False:
            raise GenerationError("refused failed soft-fork delta")
        if isinstance(delta.get("patch"), str) and delta["patch"].strip():
            provided_patch = delta["patch"]
        if isinstance(delta.get("delta_hash"), str) and HEX64_RE.fullmatch(delta["delta_hash"].lower()):
            provided_delta_hash = delta["delta_hash"].lower()

    norm = _normalize_descriptor(descriptor)

    # Canonical descriptor_hash (aligned with rules.descriptor_hash; norm is NEVER mutated after this).
    rules_mod = _try_rules_module()
    if rules and isinstance(rules.get("descriptor_hash"), str) and HEX64_RE.fullmatch(rules["descriptor_hash"].lower()):
        desc_hash = rules["descriptor_hash"].lower()
    elif rules_mod is not None and hasattr(rules_mod, "descriptor_hash"):
        desc_hash = str(rules_mod.descriptor_hash(norm)).lower()
    else:
        desc_hash = _canonical_sha256(norm)

    descriptor_json_text = json.dumps(norm, indent=2, sort_keys=True) + "\n"
    descriptor_file_sha256 = hashlib.sha256(descriptor_json_text.encode("utf-8")).hexdigest()

    hf_repo, hf_ver, hf_sha = _parse_hashfun_pkg(norm["base"]["hashfun_pkg"])
    hf_raw = norm.get("hashfun_launch") or {}
    v3_id = _compute_hashfun_v3_identity(hf_raw) if hf_raw else None

    if v3_id is not None:
        seed_id, genesis_hdr, genesis_block = v3_id
        genesis_time = int(hf_raw["genesis_time"])
    else:
        seed_id = bytes.fromhex(desc_hash)
        genesis_time = int(norm["anchors"]["btc"]["period_time"] or 1700000000)
        pow_bits = _parse_bits(norm["pow"]["pow_limit_bits"])
        genesis_hdr, genesis_block = _build_synthetic_genesis(seed_id, genesis_time, pow_bits)

    launch_id = seed_id.hex()
    genesis_hash = _sha256d(genesis_hdr)[::-1].hex()

    # Deterministic network parameters matching hashfun's derivation (20002..31998 in steps of 4).
    h_magic = _sha256_bytes(b"hashfun-magic" + seed_id)
    derived_magic = bytes(x | 0x80 for x in h_magic[:4]).hex()
    h_port = _sha256_bytes(b"hashfun-port" + seed_id)
    derived_p2p = 20002 + ((h_port[0] | (h_port[1] << 8)) % 3000) * 4
    p2p_port = int(norm["network"].get("p2p_port") or derived_p2p)
    rpc_port = int(norm["network"].get("rpc_port") or (p2p_port - 1))
    magic = str(norm["network"].get("magic") or derived_magic).lower()
    ord_port = 18080 + ((h_port[2] | (h_port[3] << 8)) % 1000)
    pages_port = 19080 + ((h_port[4] | (h_port[5] << 8)) % 920)

    slug = norm["ticker"].lower()
    btc_anc = {
        **norm["anchors"]["btc"],
        "hash": _header_hash(norm["anchors"]["btc"]["header"]),
    }
    qwen_anc = {
        **norm["anchors"]["qwen"],
        "hash": _header_hash(norm["anchors"]["qwen"]["header"]),
    }

    ctx = {
        "name": norm["name"],
        "ticker": norm["ticker"],
        "slug": slug,
        "hrp": norm["hrp"],
        "purpose": norm["purpose"],
        "launch_id": launch_id,
        "descriptor_hash": desc_hash,
        "descriptor_file_sha256": descriptor_file_sha256,
        "delta_hash": provided_delta_hash or "",
        "base": {
            "inquisition_version": norm["base"]["inquisition_version"],
            "hashfun_repo": hf_repo,
            "hashfun_version": hf_ver,
            "hashfun_sha256": hf_sha,
            "hashfun_pkg": norm["base"]["hashfun_pkg"],
        },
        "pow": norm["pow"],
        "issuance": norm["issuance"],
        "opcodes": norm["opcodes"],
        "anchors": {"btc": btc_anc, "qwen": qwen_anc},
        "p2p_port": p2p_port,
        "rpc_port": rpc_port,
        "ord_port": ord_port,
        "pages_port": pages_port,
        "magic": magic,
        "seeds": list(norm["network"].get("seeds") or []),
        "genesis_time": genesis_time,
        "genesis_hash": genesis_hash,
        "genesis_header_hex": genesis_hdr.hex(),
        "genesis_block_hex": genesis_block.hex(),
    }

    # Generate default soft-fork delta lazily via enforce.generate_delta when available.
    enforce_mod = _try_enforce_module()
    if provided_patch is None and enforce_mod is not None and hasattr(enforce_mod, "generate_delta"):
        try:
            gen_delta = enforce_mod.generate_delta(norm)
            if not gen_delta.get("ok"):
                raise GenerationError("enforce.generate_delta returned ok=False")
            provided_patch = str(gen_delta["patch"])
            if not provided_delta_hash and isinstance(gen_delta.get("delta_hash"), str):
                provided_delta_hash = gen_delta["delta_hash"].lower()
        except GenerationError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise GenerationError(f"soft-fork delta generation failed: {exc}") from None

    delta_text = tpl_build.render_delta_patch(ctx, provided_patch)

    # Always audit delta.patch against strict allowlist AND enforce.audit_delta (when available).
    delta_violations = _check_delta_patch_safe(delta_text)
    if delta_violations:
        raise GenerationError("; ".join(delta_violations))
    if enforce_mod is not None and hasattr(enforce_mod, "audit_delta"):
        audit = enforce_mod.audit_delta(delta_text, norm)
        if not audit.get("ok"):
            raise GenerationError(f"enforce.audit_delta refused delta: {'; '.join(audit.get('violations') or [])}")
        if not provided_delta_hash and isinstance(audit.get("delta_hash"), str) and HEX64_RE.fullmatch(audit["delta_hash"].lower()):
            provided_delta_hash = audit["delta_hash"].lower()

    ctx["delta_hash"] = provided_delta_hash or hashlib.sha256(delta_text.encode("utf-8")).hexdigest()
    return ctx, norm, descriptor_json_text, delta_text, interop_entry


def generate_fork_kit(
    descriptor: dict,
    out_dir: str | os.PathLike[str],
    *,
    rules: dict | None = None,
    delta: dict | None = None,
    interop_entry: dict | None = None,
) -> dict:
    """Deterministically generate a complete, self-contained fork release kit directory.

    Returns a structured manifest dict:
      {
        "ok": True,
        "out_dir": str,
        "ticker": str,
        "descriptor_hash": str,
        "platforms": list[str],
        "files": dict[str, str],   # rel_posix_path -> sha256 hex
        "manifest_path": str,
        "sha256sums_path": str,
      }
    """
    ctx, _norm_desc, descriptor_json_text, delta_text, radar_entry = _prepare_context(
        descriptor, rules=rules, delta=delta, interop_entry=interop_entry
    )
    root = Path(out_dir)
    root.mkdir(parents=True, exist_ok=True)

    slug = ctx["slug"]
    generated: dict[str, tuple[str, bool]] = {
        "descriptor.json": (descriptor_json_text, False),
        "delta.patch": (delta_text, False),
        "build/targets.json": (tpl_build.render_targets_json(ctx), False),
        "build/build-4platforms.sh": (tpl_build.render_build_4platforms_sh(ctx), True),
        "build/verify-release.sh": (tpl_build.render_verify_release_sh(ctx), True),
        ".github/workflows/release-fork.yml": (tpl_build.render_release_workflow_yml(ctx), False),
        "install.sh": (tpl_install.render_install_sh(ctx), True),
        "ord/ord.yaml": (tpl_ord.render_ord_yaml(ctx), False),
        "ord/ord-fork.patch": (tpl_ord.render_ord_patch(ctx), False),
        "ord/run-ord.sh": (tpl_ord.render_run_ord_sh(ctx), True),
        "pages/server.py": (tpl_pages.render_pages_server_py(ctx), True),
        "pages/config.json": (tpl_pages.render_pages_config_json(ctx), False),
        "pages/index.html": (tpl_pages.render_index_html(ctx), False),
        "pages/superchain.json": (tpl_pages.render_superchain_json(ctx, radar_entry), False),
        "seed/fork.conf": (tpl_seed.render_fork_conf(ctx), False),
        "seed/Dockerfile": (tpl_seed.render_dockerfile(ctx), False),
        f"seed/{slug}-seed.service": (tpl_seed.render_systemd_unit(ctx), False),
        "seed/run-seed.sh": (tpl_seed.render_run_seed_sh(ctx), True),
    }

    content_hashes: dict[str, str] = {}
    for rel in sorted(generated):
        text, is_exec = generated[rel]
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        raw_bytes = text.encode("utf-8")
        dest.write_bytes(raw_bytes)
        dest.chmod(0o755 if is_exec else 0o644)
        content_hashes[rel] = hashlib.sha256(raw_bytes).hexdigest()

    manifest = {
        "schema": "qwfork/kit-manifest/1",
        "sdk_version": 2,
        "ticker": ctx["ticker"],
        "slug": slug,
        "name": ctx["name"],
        "hrp": ctx["hrp"],
        "launch_id": ctx["launch_id"],
        "descriptor_hash": ctx["descriptor_hash"],
        "descriptor_file_sha256": ctx["descriptor_file_sha256"],
        "delta_hash": ctx["delta_hash"],
        "base": {
            "inquisition_version": ctx["base"]["inquisition_version"],
            "hashfun_repo": ctx["base"]["hashfun_repo"],
            "hashfun_version": ctx["base"]["hashfun_version"],
            "hashfun_sha256": ctx["base"]["hashfun_sha256"],
        },
        "network": {
            "p2p_port": ctx["p2p_port"],
            "rpc_port": ctx["rpc_port"],
            "ord_port": ctx["ord_port"],
            "pages_port": ctx["pages_port"],
            "magic": ctx["magic"],
            "genesis_hash": ctx["genesis_hash"],
        },
        "anchors": {
            "btc": {
                "height": ctx["anchors"]["btc"]["height"],
                "hash": ctx["anchors"]["btc"]["hash"],
                "period_time": ctx["anchors"]["btc"]["period_time"],
                "confs": ctx["anchors"]["btc"]["confs"],
                "regtest": ctx["anchors"]["btc"]["regtest"],
            },
            "qwen": {
                "height": ctx["anchors"]["qwen"]["height"],
                "hash": ctx["anchors"]["qwen"]["hash"],
                "period_time": ctx["anchors"]["qwen"]["period_time"],
                "confs": ctx["anchors"]["qwen"]["confs"],
                "regtest": ctx["anchors"]["qwen"]["regtest"],
            },
        },
        "platforms": list(PLATFORMS),
        "routes": list(REQUIRED_ROUTES),
        "deeplink_kinds": sorted(links.KINDS),
        "security": {
            "mining_off_by_default": True,
            "relay_holds_no_key": True,
            "relay_spends_nothing": True,
            "base_integrity_gate_enabled": True,
            "installer_verifies_sha256sums": True,
        },
        "files": content_hashes,
    }
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    manifest_path = root / "MANIFEST.json"
    manifest_path.write_bytes(manifest_bytes)
    manifest_path.chmod(0o644)
    manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()

    sums_entries = dict(content_hashes)
    sums_entries["MANIFEST.json"] = manifest_hash
    sums_text = "".join(f"{sums_entries[rel]}  {rel}\n" for rel in sorted(sums_entries))
    sums_bytes = sums_text.encode("utf-8")
    sums_path = root / "SHA256SUMS"
    sums_path.write_bytes(sums_bytes)
    sums_path.chmod(0o644)
    sums_hash = hashlib.sha256(sums_bytes).hexdigest()

    all_files = dict(sums_entries)
    all_files["SHA256SUMS"] = sums_hash

    return {
        "ok": True,
        "out_dir": str(root),
        "ticker": ctx["ticker"],
        "descriptor_hash": ctx["descriptor_hash"],
        "platforms": list(PLATFORMS),
        "files": all_files,
        "manifest_path": str(manifest_path),
        "sha256sums_path": str(sums_path),
    }


def _collect_kit_files(root: Path) -> set[str]:
    """List relative POSIX paths inside kit_dir, ignoring Python __pycache__ bytecode."""
    found: set[str] = set()
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(root).parts
        if "__pycache__" in rel_parts or p.suffix == ".pyc":
            continue
        found.add(p.relative_to(root).as_posix())
    return found


def _safe_read_text(path: Path) -> tuple[str | None, str | None]:
    if not path.is_file():
        return None, f"{path.name} missing"
    try:
        return path.read_text(encoding="utf-8"), None
    except (OSError, UnicodeDecodeError) as exc:
        return None, f"{path.name} unreadable/non-UTF-8: {exc}"


def _safe_read_json(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    text, err = _safe_read_text(path)
    if err is not None or text is None:
        return None, err
    try:
        obj = json.loads(text)
    except ValueError as exc:
        return None, f"{path.name} invalid JSON: {exc}"
    if not isinstance(obj, dict):
        return None, f"{path.name} must contain a JSON object"
    return obj, None


def _safe_read_ini(path: Path) -> tuple[configparser.ConfigParser | None, str | None]:
    text, err = _safe_read_text(path)
    if err is not None or text is None:
        return None, err
    cfg = configparser.ConfigParser()
    try:
        cfg.read_string(text)
    except configparser.Error as exc:
        return None, f"{path.name} invalid INI: {exc}"
    return cfg, None


def verify_kit(kit_dir: str | os.PathLike[str]) -> dict:
    """Verify every checksum, security invariant, platform target, and route in a generated fork kit.

    Never raises on tampered/corrupted/non-UTF-8 files; fails closed and returns
    `{"ok": False, "kit_dir": ..., "checks": [...], "errors": [...], "verified_files": int}`.
    """
    root = Path(kit_dir)
    checks: list[dict[str, Any]] = []
    errors: list[str] = []
    verified_files = 0

    def record(name: str, ok: bool, detail: str) -> None:
        checks.append({"check": name, "ok": bool(ok), "detail": detail})
        if not ok:
            errors.append(f"{name}: {detail}")

    if not root.is_dir():
        record("kit_dir", False, f"directory does not exist: {root}")
        return {"ok": False, "kit_dir": str(root), "checks": checks, "errors": errors, "verified_files": 0}

    manifest_path = root / "MANIFEST.json"
    sums_path = root / "SHA256SUMS"

    manifest, m_err = _safe_read_json(manifest_path)
    if m_err is not None or manifest is None or manifest.get("schema") != "qwfork/kit-manifest/1":
        record("manifest_json", False, m_err or "unexpected manifest schema")
        return {"ok": False, "kit_dir": str(root), "checks": checks, "errors": errors, "verified_files": 0}
    record("manifest_json", True, f"valid manifest for {manifest.get('ticker')}")

    if not sums_path.is_file():
        record("sha256sums_exists", False, "SHA256SUMS is missing")
        return {"ok": False, "kit_dir": str(root), "checks": checks, "errors": errors, "verified_files": 0}

    # 1. Strict SHA256SUMS + MANIFEST checksum cross-verification
    manifest_files = manifest.get("files")
    if not isinstance(manifest_files, dict) or not manifest_files:
        record("manifest_files", False, "MANIFEST.json has no files map")
        return {"ok": False, "kit_dir": str(root), "checks": checks, "errors": errors, "verified_files": 0}

    try:
        sums_raw = sums_path.read_bytes()
        sums_text = sums_raw.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        record("sha256sums_utf8", False, f"SHA256SUMS unreadable or non-UTF-8: {exc}")
        return {"ok": False, "kit_dir": str(root), "checks": checks, "errors": errors, "verified_files": 0}

    parsed_sums: dict[str, str] = {}
    parse_bad = False
    for idx, line in enumerate(sums_text.splitlines(), 1):
        m = SHA256_LINE_RE.fullmatch(line)
        if not m:
            record("sha256sums_format", False, f"malformed line {idx} in SHA256SUMS")
            parse_bad = True
            break
        digest, rel = m.group(1), m.group(2)
        if rel in parsed_sums:
            record("sha256sums_format", False, f"duplicate entry {rel} in SHA256SUMS")
            parse_bad = True
            break
        parsed_sums[rel] = digest

    expected_set = set(manifest_files.keys()) | {"MANIFEST.json"}
    if not parse_bad:
        if set(parsed_sums.keys()) != expected_set:
            missing = sorted(expected_set - set(parsed_sums.keys()))
            extra = sorted(set(parsed_sums.keys()) - expected_set)
            record("sha256sums_entries", False, f"entry mismatch (missing={missing}, extra={extra})")
        else:
            record("sha256sums_entries", True, f"{len(parsed_sums)} entries match MANIFEST.json")

        mismatches: list[str] = []
        for rel in sorted(expected_set):
            fp = root / rel
            if not fp.is_file():
                mismatches.append(f"missing:{rel}")
                continue
            try:
                actual = _sha256_file(fp)
            except OSError as exc:
                mismatches.append(f"unreadable:{rel} ({exc})")
                continue
            if parsed_sums.get(rel) != actual:
                mismatches.append(f"sha256sums_mismatch:{rel}")
                continue
            if rel != "MANIFEST.json" and manifest_files.get(rel) != actual:
                mismatches.append(f"manifest_mismatch:{rel}")
                continue
            verified_files += 1

        if mismatches:
            record("checksums", False, ", ".join(mismatches))
        else:
            canonical_sums = "".join(f"{parsed_sums[rel]}  {rel}\n" for rel in sorted(parsed_sums)).encode("utf-8")
            if sums_raw != canonical_sums:
                record("checksums", False, "SHA256SUMS bytes differ from canonical sorted digest table")
            else:
                record("checksums", True, f"all {verified_files} file SHA-256 digests verified")

    # 2. Check exact file tree (no unexpected/injected files)
    actual_files = _collect_kit_files(root)
    expected_on_disk = expected_set | {"SHA256SUMS"}
    if actual_files != expected_on_disk:
        missing = sorted(expected_on_disk - actual_files)
        extra = sorted(actual_files - expected_on_disk)
        record("file_tree", False, f"unexpected file tree delta (missing={missing}, extra={extra})")
    else:
        record("file_tree", True, f"exact {len(actual_files)} expected kit files present")

    # 3. Descriptor integrity & hash parity with MANIFEST.json
    desc_issues: list[str] = []
    desc_obj, d_err = _safe_read_json(root / "descriptor.json")
    if d_err is not None or desc_obj is None:
        desc_issues.append(d_err or "descriptor.json missing")
    else:
        rules_mod = _try_rules_module()
        calc_hash = (
            str(rules_mod.descriptor_hash(desc_obj)).lower()
            if rules_mod is not None and hasattr(rules_mod, "descriptor_hash")
            else _canonical_sha256(desc_obj)
        )
        if calc_hash != manifest.get("descriptor_hash"):
            desc_issues.append(f"descriptor.json hash {calc_hash} != manifest {manifest.get('descriptor_hash')}")
        if manifest.get("descriptor_file_sha256"):
            try:
                fsha = _sha256_file(root / "descriptor.json")
                if fsha != manifest.get("descriptor_file_sha256"):
                    desc_issues.append("descriptor.json file sha256 mismatch")
            except OSError as exc:
                desc_issues.append(f"descriptor.json unreadable: {exc}")
    record("descriptor_integrity", not desc_issues, "descriptor.json hash matches MANIFEST.json" if not desc_issues else "; ".join(desc_issues))

    # 4. Mining OFF by default across manifest, descriptor, seed/fork.conf, install.sh, run-seed.sh
    mining_issues: list[str] = []
    sec = manifest.get("security") if isinstance(manifest.get("security"), dict) else {}
    if sec.get("mining_off_by_default") is not True:
        mining_issues.append("manifest.security.mining_off_by_default != true")

    if desc_obj is not None:
        if (desc_obj.get("mining") or {}).get("enabled") is not False:
            mining_issues.append("descriptor.json mining.enabled != false")
        if (desc_obj.get("issuance") or {}).get("premint", -1) != 0:
            mining_issues.append("descriptor.json issuance.premint != 0")

    cfg, cfg_err = _safe_read_ini(root / "seed" / "fork.conf")
    if cfg_err is not None or cfg is None:
        mining_issues.append(f"seed/fork.conf: {cfg_err}")
    else:
        if cfg.get("mining", "gen", fallback="") != "0":
            mining_issues.append("seed/fork.conf missing gen=0")
        if cfg.get("mining", "mine", fallback="") != "0":
            mining_issues.append("seed/fork.conf missing mine=0")
        if cfg.get("relay", "qwg_relay_pay", fallback="") != "0":
            mining_issues.append("seed/fork.conf qwg_relay_pay != 0")

    install_text, inst_err = _safe_read_text(root / "install.sh")
    if inst_err is not None or install_text is None:
        mining_issues.append(f"install.sh: {inst_err}")
        install_text = ""
    else:
        if "mine=0" not in install_text or "gen=0" not in install_text or "MINING_ENABLED=0" not in install_text:
            mining_issues.append("install.sh missing mine=0/gen=0/MINING_ENABLED=0")
        if re.search(r"(?m)^\s*(mine|gen)\s*=\s*1\b", install_text):
            mining_issues.append("install.sh sets mine=1 or gen=1")

    run_seed_text, rs_err = _safe_read_text(root / "seed" / "run-seed.sh")
    if rs_err is not None or run_seed_text is None:
        mining_issues.append(f"seed/run-seed.sh: {rs_err}")
    elif "-gen=0" not in run_seed_text or 'MINING_ENABLED="${MINING_ENABLED:-0}"' not in run_seed_text:
        mining_issues.append("seed/run-seed.sh missing -gen=0 / MINING_ENABLED=0 default")

    record(
        "mining_off_by_default",
        not mining_issues,
        "mining OFF by default across manifest, descriptor, installer, and seed bundle"
        if not mining_issues
        else "; ".join(mining_issues),
    )

    # 5. All 4 platforms across manifest, targets.json, build script, workflow, and installer
    plat_issues: list[str] = []
    if tuple(manifest.get("platforms") or ()) != PLATFORMS:
        plat_issues.append(f"manifest.platforms={manifest.get('platforms')} != {list(PLATFORMS)}")

    t_obj, t_err = _safe_read_json(root / "build" / "targets.json")
    if t_err is not None or t_obj is None:
        plat_issues.append(f"build/targets.json: {t_err}")
    elif tuple(t_obj.get("platforms") or ()) != PLATFORMS:
        plat_issues.append("build/targets.json missing platforms")

    wf_text, wf_err = _safe_read_text(root / ".github" / "workflows" / "release-fork.yml")
    if wf_err is not None or wf_text is None:
        plat_issues.append(f"release-fork.yml: {wf_err}")
        wf_text = ""

    build_sh_text, bsh_err = _safe_read_text(root / "build" / "build-4platforms.sh")
    if bsh_err is not None or build_sh_text is None:
        plat_issues.append(f"build-4platforms.sh: {bsh_err}")
        build_sh_text = ""

    for plat in PLATFORMS:
        if plat not in wf_text:
            plat_issues.append(f"workflow missing platform {plat}")
        if plat not in build_sh_text:
            plat_issues.append(f"build-4platforms.sh missing platform {plat}")
        if plat not in install_text:
            plat_issues.append(f"install.sh missing platform {plat}")

    record(
        "platforms_4",
        not plat_issues,
        f"all 4 platforms verified ({', '.join(PLATFORMS)})" if not plat_issues else "; ".join(plat_issues),
    )

    # 6. Installer SHA256SUMS + descriptor hash + base pin + anchor verification
    inst_issues: list[str] = []
    for token in (
        "SHA256SUMS",
        "HASHFUN_SHA256",
        "DESCRIPTOR_HASH",
        "DESCRIPTOR_FILE_SHA256",
        "BTC_ANCHOR_HASH",
        "QWEN_ANCHOR_HASH",
        "verify_archive_against_sums",
    ):
        if token not in install_text:
            inst_issues.append(f"install.sh missing {token}")
    record(
        "installer_verification",
        not inst_issues,
        "install.sh verifies SHA256SUMS, descriptor hash, pinned hashfun package, and BTC/QWEN anchors"
        if not inst_issues
        else "; ".join(inst_issues),
    )

    # 7. Base-integrity admission gate, strict delta allowlist, and workflow binary scan
    gate_issues: list[str] = []
    if cfg is not None:
        if cfg.get("admission", "base_integrity_gate", fallback="") != "1":
            gate_issues.append("seed/fork.conf base_integrity_gate != 1")
        if cfg.get("admission", "reject_tampered_base", fallback="") != "1":
            gate_issues.append("seed/fork.conf reject_tampered_base != 1")
        if cfg.get("admission", "inquisition_version", fallback="") != DEFAULT_INQUISITION_VERSION:
            gate_issues.append("seed/fork.conf inquisition_version != 29.4")
    else:
        gate_issues.append("seed/fork.conf unreadable")

    if "BASE_INTEGRITY.json" not in wf_text or "SHA256SUMS" not in wf_text:
        gate_issues.append("release-fork.yml missing base-integrity scan or SHA256SUMS step")

    delta_text, delta_err = _safe_read_text(root / "delta.patch")
    if delta_err is not None or delta_text is None:
        gate_issues.append(f"delta.patch: {delta_err}")
    else:
        gate_issues.extend(_check_delta_patch_safe(delta_text))
        enforce_mod = _try_enforce_module()
        if enforce_mod is not None and desc_obj is not None and hasattr(enforce_mod, "audit_delta"):
            try:
                aud = enforce_mod.audit_delta(delta_text, desc_obj)
                if not aud.get("ok"):
                    gate_issues.extend(aud.get("violations") or ["enforce.audit_delta failed"])
            except Exception as exc:  # noqa: BLE001
                gate_issues.append(f"enforce.audit_delta error: {exc}")

    record(
        "base_integrity_gate",
        not gate_issues,
        "base-integrity admission gate and strict soft-fork delta verified"
        if not gate_issues
        else "; ".join(gate_issues),
    )

    # 8. ord support + unified diff hunk count validation
    ord_issues: list[str] = []
    rpc_port_str = str((manifest.get("network") or {}).get("rpc_port") or "")
    for rel in ("ord/ord.yaml", "ord/ord-fork.patch", "ord/run-ord.sh"):
        txt, err = _safe_read_text(root / rel)
        if err is not None or txt is None:
            ord_issues.append(f"{rel}: {err}")
        else:
            if rpc_port_str and rpc_port_str not in txt:
                ord_issues.append(f"{rel} does not reference fork rpc_port {rpc_port_str}")
            if rel == "ord/ord-fork.patch":
                ord_issues.extend(_check_unified_diff_hunks(txt))
    record("ord_support", not ord_issues, "ord config, patch hunks, and launcher verified" if not ord_issues else "; ".join(ord_issues))

    # 9. Explorer routes & pages server Python AST
    route_issues: list[str] = []
    if tuple(manifest.get("routes") or ()) != REQUIRED_ROUTES:
        route_issues.append("manifest.routes incomplete")

    server_src, srv_err = _safe_read_text(root / "pages" / "server.py")
    if srv_err is not None or server_src is None:
        route_issues.append(f"pages/server.py: {srv_err}")
    else:
        try:
            ast.parse(server_src, filename=str(root / "pages" / "server.py"))
        except SyntaxError as exc:
            route_issues.append(f"pages/server.py syntax error: {exc}")
        for tok in ("/post/", "/graph/id/", "/graph/relay", "/graph/relay.json", "/d/", "/chain/header/", "/graph/superchain.json"):
            if tok not in server_src:
                route_issues.append(f"pages/server.py missing route {tok}")

    idx_src, idx_err = _safe_read_text(root / "pages" / "index.html")
    if idx_err is not None or idx_src is None:
        route_issues.append(f"pages/index.html: {idx_err}")
    else:
        for tok in ("/post/", "/graph/id/", "/graph/relay", "/graph/relay.json", "/d/", "/chain/header/", "/graph/superchain.json"):
            if tok not in idx_src:
                route_issues.append(f"pages/index.html missing route reference {tok}")

    pcfg, pcfg_err = _safe_read_json(root / "pages" / "config.json")
    if pcfg_err is not None or pcfg is None:
        route_issues.append(f"pages/config.json: {pcfg_err}")
    else:
        if tuple(pcfg.get("routes") or ()) != REQUIRED_ROUTES:
            route_issues.append("pages/config.json routes mismatch")
        relay_obj = pcfg.get("relay") if isinstance(pcfg.get("relay"), dict) else {}
        if relay_obj.get("holds_key") is not False or relay_obj.get("spends_coins") is not False:
            route_issues.append("pages/config.json relay must hold no key and spend nothing")

    sc, sc_err = _safe_read_json(root / "pages" / "superchain.json")
    if sc_err is not None or sc is None:
        route_issues.append(f"pages/superchain.json: {sc_err}")
    else:
        tickers = {c.get("ticker") for c in (sc.get("chains") or []) if isinstance(c, dict)}
        if manifest.get("ticker") not in tickers:
            route_issues.append("pages/superchain.json missing fork ticker entry")

    record(
        "explorer_routes",
        not route_issues,
        f"all {len(REQUIRED_ROUTES)} stable routes & pages server verified"
        if not route_issues
        else "; ".join(route_issues),
    )

    # 10. Seed bundle completeness
    slug = str(manifest.get("slug") or str(manifest.get("ticker", "")).lower())
    seed_issues: list[str] = []
    for rel in ("seed/fork.conf", "seed/Dockerfile", f"seed/{slug}-seed.service", "seed/run-seed.sh"):
        if not (root / rel).is_file():
            seed_issues.append(f"{rel} missing")
    record("seed_bundle", not seed_issues, "seed node bundle complete" if not seed_issues else "; ".join(seed_issues))

    return {
        "ok": len(errors) == 0,
        "kit_dir": str(root),
        "checks": checks,
        "errors": errors,
        "verified_files": verified_files,
    }
