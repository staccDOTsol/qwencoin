"""Enforced base-unfuckability for Qwencoin forks on Bitcoin Inquisition 29.4 + hashfun.

"The base stays unfuckable-with, and it's enforced, not promised. Change the base
and you're not in the network."

Python 3.10+ standard library only.

Components:
  - `pinned_base()`: immutable cryptographic identity of Bitcoin Inquisition v29.4,
    the pinned hashfun release (`HASHFUNPKG` / `sdk/qwfork/base.py`), and the repo's
    base patch SHA-256 hashes (`patches/*`).
  - `generate_delta(descriptor)`: deterministically generates a soft-fork-only delta
    manifest and unified patch targeting ONLY allowlisted consensus parameter and
    Tapscript OP_SUCCESSx registration headers — NEVER base validation, script
    interpreter, secp256k1, PoW engine, or supply-cap logic.
  - `audit_delta(patch_text, descriptor)`: unified-diff parser & security auditor that
    FAILS CLOSED on any forbidden file, path traversal, binary/rename/symlink smuggling,
    base consensus invariant tamper (inflation/supply cap, signature/BIP340/Taproot
    weakening, PoW bypass, non-OP_SUCCESS opcode rewrite, premint/mining arming,
    preprocessor macro hijack), or any deviation from the descriptor's declared delta.
  - `scan_binary(binary_path, expected_manifest, sha256sums=None)`: verifies built
    node binaries/artifacts against SHA256SUMS, embedded `QWFORK_DELTA_V2` manifest
    marker, pinned base/package hash, and tamper/native-SHA256 checks.
  - `admit_fork(descriptor, package_hash, anchors_verified, delta_audit, binary_scan=None)`:
    node-admission gate refusing any fork whose rules, package hash, anchors, base
    delta audit, or binary scan fail verification.
"""
from __future__ import annotations

import hashlib
import json
import re
import struct
from pathlib import Path
from typing import Any

from . import base, rules

DELTA_SCHEMA = "qwfork-delta-v2"
DELTA_MAGIC = b"QWFORK_DELTA_V2\x00"
DELTA_END_MAGIC = b"\x00QWFORK_DELTA_END"

PINNED_INQUISITION: dict[str, str] = {
    "repository": "bitcoin-inquisition/bitcoin",
    "version": "29.4",
    "tag": "v29.4-inq",
}

# Exact immutable SHA-256 digests of the repository's pinned base patches (`patches/*`).
PINNED_PATCH_SHA256: dict[str, str] = {
    "bitcoin-v29.4-inq-qwencoin.patch": "4bb55dd43b7b8e3a6750a116f7bbe7a645fff6f66c731844760cb2dc20c86341",
    "bitcoin_hashes-0.14.101-qsha.patch": "b8ca552a0537530622c64722f45fc09853f7595bd06619ed81235efaf77d7907",
    "ord-0.29.1-qwencoin.patch": "92721b77c4c62df9036fabde8f5873204e5f3e52fd60a235d4fb71daedaabc76",
    "qwencoin-v29.4-pyth-exchange-consensus.patch": "3741f4f26a3e15a48b49ca1d06c6d6bf75207f8bda2c5bf8a6f54a9c320cd70d",
    "secp256k1-sys-0.10.1-qsha.patch": "a5742c22c3f478d1e7be883f989e94a86f1e11a4761b93e97e639c09efdf5038",
}

# ONLY files a soft-fork delta is permitted to generate/touch.
ALLOWLISTED_DELTA_FILES: frozenset[str] = frozenset({
    "fork-delta-manifest.json",
    "src/kernel/fork_params_generated.h",
    "src/script/op_success_fork_slots.h",
})

# Explicitly categorized critical Bitcoin Inquisition / hashfun base paths (for crisp diagnostics).
FORBIDDEN_BASE_CATEGORIES: tuple[tuple[str, str], ...] = (
    ("src/validation.cpp", "block/transaction/subsidy consensus validation"),
    ("src/validation.h", "consensus validation header"),
    ("src/consensus/", "core consensus parameters, supply cap, or merkle/tx checks"),
    ("src/script/interpreter", "script interpreter / signature verification / Taproot rules"),
    ("src/script/script", "core Bitcoin opcode definitions"),
    ("src/script/sigcache", "signature verification cache"),
    ("src/secp256k1/", "libsecp256k1 / BIP340 Schnorr / ECDSA cryptographic verification"),
    ("src/crypto/", "SHA-256 / qsha / qwork cryptographic primitives"),
    ("src/pow.", "proof-of-work verification and difficulty retargeting"),
    ("src/kernel/chainparams", "base chainparams"),
    ("src/kernel/launch", "hashfun consensus launch parser"),
    ("src/launchcurve", "hashfun bonding curve issuance consensus"),
    ("src/launchyield", "hashfun payment obligation consensus"),
    ("src/init.cpp", "node startup and consensus initialization"),
    ("src/rpc/mining", "mining RPC control"),
    ("src/node/miner", "block template / mining engine"),
    ("patches/", "pinned base patches"),
    ("HASHFUNPKG", "pinned hashfun release digest"),
    ("CMakeLists.txt", "build system configuration"),
)

# Consensus-invariant tamper patterns checked on EVERY added/removed hunk line.
_FORBIDDEN_HUNK_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"\b(MAX_MONEY|GetBlockSubsidy|MoneyRange|nSubsidy)\b.*(=|<<|>>|\*|\+)|#\s*(define|undef)\s+MAX_MONEY\b"),
        "inflation/supply-cap consensus invariant modification",
    ),
    (
        re.compile(
            r"\b(VerifyScript|EvalScript|CheckSignatureEncoding|VerifyWitnessProgram|"
            r"VerifyTaprootCommitment|CheckSchnorrSignature|secp256k1_schnorrsig_verify|"
            r"secp256k1_ecdsa_verify|CheckECDSASignature)\b"
        ),
        "signature or Taproot/BIP340 verification logic modification",
    ),
    (
        re.compile(r"\b(CheckProofOfWork|CheckBlockProofOfWork|CheckBlockHeader|ContextualCheckBlockHeader)\b"),
        "proof-of-work verification bypass attempt",
    ),
    (
        re.compile(
            r"\b(OP_CHECKSIG|OP_CHECKSIGVERIFY|OP_CHECKMULTISIG|OP_CHECKMULTISIGVERIFY|"
            r"OP_CHECKSIGADD|OP_RETURN|OP_DUP|OP_HASH160|OP_SHA256|OP_EQUAL|OP_EQUALVERIFY|"
            r"OP_VERIFY|OP_CLTV|OP_CHECKLOCKTIMEVERIFY|OP_CSV|OP_CHECKSEQUENCEVERIFY|"
            r"OP_INVALIDOPCODE)\b\s*(=|:)"
        ),
        "non-OP_SUCCESS legacy/consensus opcode rewrite attempt",
    ),
    (
        re.compile(r"^\s*#\s*(define|undef)\s+(?!QWFORK_FORK_PARAMS_GENERATED_H\b|QWFORK_OP_SUCCESS_FORK_SLOTS_H\b)"),
        "unauthorized preprocessor macro definition/undefinition",
    ),
    (
        re.compile(r'^\s*#\s*include\s*[<"](?!(?:cstdint|cstddef|array|string_view)\b)'),
        "unauthorized header include in generated consensus header",
    ),
    (
        re.compile(
            r'\bFORK_PREMINT\s*=(?!=)\s*(?!0\s*[;,)])\S+|'
            r'\bpremint"?\s*[:=](?!=)\s*(?!0(?:\s*[,};]|$))\S+',
            re.IGNORECASE,
        ),
        "nonzero premint violation in delta",
    ),
    (
        re.compile(
            r'\bFORK_MINING_DEFAULT_ENABLED\s*=(?!=)\s*true\b|'
            r'\bmining_enabled"?\s*[:=](?!=)\s*true\b',
            re.IGNORECASE,
        ),
        "mining enabled by default violation in delta",
    ),
    (
        re.compile(r"\b(__asm__|asm\s*\(|__attribute__|extern\s+\"C\"|return\s+true\s*;)"),
        "imperative/inline executable code injection inside declarative parameter header",
    ),
)

# Forbidden raw markers in binaries (anti-backdoor scan)
_FORBIDDEN_BINARY_MARKERS: tuple[tuple[bytes, str], ...] = (
    (b'"mining_enabled":true', "binary embeds mining_enabled=true"),
    (b'"mining_enabled": true', "binary embeds mining_enabled=true"),
    (b"FORK_MINING_DEFAULT_ENABLED=true", "binary enables mining by default"),
    (b"FORK_BYPASS_SIG", "binary contains signature-bypass marker"),
    (b"SKIP_POW_CHECK", "binary contains PoW-bypass marker"),
    (b"DISABLE_TAPROOT", "binary contains Taproot-weakening marker"),
    (b"BYPASS_MAX_MONEY", "binary contains supply-cap bypass marker"),
    (b"REDEFINE_LEGACY_OP", "binary contains legacy opcode hijack marker"),
)

# Native SHA-256 first 8 round constants (little-endian 32-bit) and libsecp256k1 BIP340/MuSig2 midstates
# (matching tests/check_binary.py for compiled_sha256 model-hash forks).
_SHA256_K_PREFIX = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5,
    0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
)
_SHA256_K_PACKED_LE = b"".join(struct.pack("<I", k) for k in _SHA256_K_PREFIX)
_SECP_MIDSTATE_WORDS: dict[str, int] = {
    "BIP0340/nonce": 0x46615B35,
    "BIP0340/aux": 0x24DD3219,
    "BIP0340/challenge": 0x9CECBA11,
    "secp256k1_ellswift_encode": 0xD1A6524B,
    "secp256k1_ellswift_create": 0xD29E1BF5,
    "bip324_ellswift_xonly_ecdh": 0x8C12D730,
    "MuSig/aux": 0xA19E884B,
    "MuSig/nonce": 0x07101B64,
    "MuSig/noncecoef": 0x2C7D5A45,
    "KeyAgg list": 0xB399D5E0,
    "KeyAgg coefficient": 0x6EF02C5A,
}

_HUNK_HDR_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_SLOT_STRUCT_RE = re.compile(r"\{\s*(\d+)\s*,\s*\"(OP_[A-Z0-9_]+)\"")
_SHA256SUM_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+[* ]?(.+?)\s*$")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class EnforcementError(RuntimeError):
    """Raised when base-integrity or soft-fork enforcement fails closed."""


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _repo_root() -> Path | None:
    """Locate the qwencoin repository root if running from a checkout."""
    cand = Path(__file__).resolve().parents[2]
    if (cand / "HASHFUNPKG").is_file() and (cand / "patches").is_dir():
        return cand
    return None


def _c_escape(text: str) -> str:
    """Escape an arbitrary UTF-8 string into a safe C++ string literal body."""
    out: list[str] = []
    for b in text.encode("utf-8"):
        if b == 0x22:
            out.append('\\"')
        elif b == 0x5C:
            out.append("\\\\")
        elif 0x20 <= b <= 0x7E:
            out.append(chr(b))
        else:
            out.append(f"\\x{b:02x}")
    return "".join(out)


def pinned_base() -> dict[str, Any]:
    """Return the immutable pinned base identity (Bitcoin Inquisition 29.4 + HASHFUNPKG + repo patches)."""
    pin_repo, pin_ver, pin_sha = base.PIN
    active_repo, active_ver, active_sha = base.pin()

    hashfun_info = {
        "repository": pin_repo,
        "version": pin_ver,
        "sha256": pin_sha,
        "package_line": f"{pin_repo} {pin_ver} {pin_sha}",
    }

    repo = _repo_root()
    repo_pin_mismatches: list[str] = []
    if (active_repo, active_ver, active_sha) != (pin_repo, pin_ver, pin_sha):
        repo_pin_mismatches.append(
            f"QWFORK_HASHFUNPKG override ({active_repo} {active_ver} {active_sha}) differs from pinned {hashfun_info['package_line']}"
        )

    if repo is not None:
        hf_file = repo / "HASHFUNPKG"
        if hf_file.is_file():
            disk_line = " ".join(hf_file.read_text(encoding="utf-8").split("#")[0].split())
            if disk_line != hashfun_info["package_line"]:
                repo_pin_mismatches.append(
                    f"HASHFUNPKG on disk ({disk_line!r}) differs from pin ({hashfun_info['package_line']!r})"
                )
        patches_dir = repo / "patches"
        for pname, expected_sha in sorted(PINNED_PATCH_SHA256.items()):
            pfile = patches_dir / pname
            if not pfile.is_file():
                repo_pin_mismatches.append(f"missing pinned base patch: patches/{pname}")
            else:
                got = _sha256_file(pfile)
                if got != expected_sha:
                    repo_pin_mismatches.append(
                        f"patches/{pname} sha256 mismatch: got {got}, pinned {expected_sha}"
                    )

    core = {
        "inquisition": dict(PINNED_INQUISITION),
        "hashfun": hashfun_info,
        "patches": dict(PINNED_PATCH_SHA256),
    }
    base_digest = rules.canonical_sha256(core)
    return {
        **core,
        "base_digest": base_digest,
        "repo_pins_verified": repo is not None and not repo_pin_mismatches,
        "repo_pin_mismatches": repo_pin_mismatches,
        "allowlisted_delta_files": sorted(ALLOWLISTED_DELTA_FILES),
    }


def _render_fork_params_header(norm: dict[str, Any], desc_hash: str, base_info: dict[str, Any]) -> str:
    """Render deterministic declarative C++ header `src/kernel/fork_params_generated.h`."""
    pow_sec = norm["pow"]
    iss_sec = norm["issuance"]
    ops_sec = norm["opcodes"]
    anc_sec = norm["anchors"]
    net_sec = norm["network"]

    btc_hdr = bytes.fromhex(anc_sec["btc"]["header"])
    qwen_hdr = bytes.fromhex(anc_sec["qwen"]["header"])
    btc_hash = hashlib.sha256(hashlib.sha256(btc_hdr).digest()).digest()[::-1].hex()
    qwen_hash = hashlib.sha256(hashlib.sha256(qwen_hdr).digest()).digest()[::-1].hex()

    enabled_inq: dict[str, int] = {}
    default_act = int(ops_sec.get("activation_height", 1))
    for item in ops_sec.get("inquisition", []):
        if isinstance(item, str):
            enabled_inq[item] = default_act
        elif isinstance(item, dict):
            enabled_inq[item["name"]] = int(item.get("activation_height", default_act))

    # Strictly sanitize virtual_work into pure decimal digits (never raw interpolation).
    vw_raw = iss_sec.get("virtual_work")
    if vw_raw is None:
        vw_str = "0"
    else:
        vw_int = rules._parse_large_uint(vw_raw)
        if vw_int is None or not (0 < vw_int <= 2**160):
            raise EnforcementError(f"invalid virtual_work for header generation: {vw_raw!r}")
        vw_str = str(vw_int)

    pow_bits_int = rules._parse_bits(pow_sec["pow_limit_bits"])
    if pow_bits_int is None:
        raise EnforcementError(f"invalid pow_limit_bits for header generation: {pow_sec['pow_limit_bits']!r}")

    lines = [
        "// GENERATED BY qwfork.enforce — SOFT-FORK PARAMETERS ONLY.",
        "// Base consensus (Bitcoin Inquisition 29.4 + hashfun) is immutable.",
        "#ifndef QWFORK_FORK_PARAMS_GENERATED_H",
        "#define QWFORK_FORK_PARAMS_GENERATED_H",
        "#include <cstdint>",
        "#include <string_view>",
        "",
        "namespace qwfork::params {",
        f'inline constexpr std::string_view BASE_INQUISITION_TAG = "{_c_escape(PINNED_INQUISITION["tag"])}";',
        f'inline constexpr std::string_view BASE_HASHFUN_SHA256 = "{_c_escape(base_info["hashfun"]["sha256"])}";',
        f'inline constexpr std::string_view BASE_DIGEST = "{_c_escape(base_info["base_digest"])}";',
        f'inline constexpr std::string_view DESCRIPTOR_HASH = "{_c_escape(desc_hash)}";',
        f'inline constexpr std::string_view FORK_NAME = "{_c_escape(norm["name"])}";',
        f'inline constexpr std::string_view FORK_TICKER = "{_c_escape(norm["ticker"])}";',
        f'inline constexpr std::string_view FORK_HRP = "{_c_escape(norm["hrp"])}";',
        "",
        "// Unbreakable invariants (checked at compile time and by delta auditor)",
        "inline constexpr int64_t FORK_PREMINT = 0;",
        "inline constexpr bool FORK_MINING_DEFAULT_ENABLED = false;",
        f"inline constexpr int64_t FORK_MAX_SUPPLY = {int(iss_sec['max_supply'])}LL;",
        "static_assert(FORK_PREMINT == 0, \"premint is forbidden\");",
        "static_assert(!FORK_MINING_DEFAULT_ENABLED, \"mining must default to off\");",
        f"static_assert(FORK_MAX_SUPPLY > 0 && FORK_MAX_SUPPLY <= {rules.MAX_MONEY}LL, \"supply cap exceeded\");",
        "",
        "// Proof of Work",
        f'inline constexpr std::string_view POW_MODE = "{_c_escape(pow_sec["mode"])}";',
        f"inline constexpr uint32_t POW_LIMIT_BITS = 0x{pow_bits_int:08x}U;",
        f"inline constexpr int64_t TARGET_SPACING = {int(pow_sec['target_spacing'])}LL;",
        f"inline constexpr int64_t LWMA_WINDOW = {int(pow_sec['lwma_window'])}LL;",
        f"inline constexpr int64_t FTL_SECONDS = {int(pow_sec['ftl'])}LL;",
        f'inline constexpr std::string_view POW_MODEL_HASH = "{_c_escape(pow_sec.get("model_hash") or "")}";',
        f'inline constexpr std::string_view POW_WEIGHT_SHA256 = "{_c_escape(pow_sec.get("weight_sha256") or "")}";',
        f'inline constexpr std::string_view POW_QWORK_MODE = "{_c_escape(pow_sec.get("qwork_mode") or "")}";',
        "",
        "// Issuance",
        f'inline constexpr std::string_view ISSUANCE_MODE = "{_c_escape(iss_sec["mode"])}";',
        f"inline constexpr uint16_t CREATOR_FEE_BPS = {int(iss_sec.get('creator_fee_bps') or 0)}U;",
        f"inline constexpr int64_t INITIAL_SUBSIDY = {int(iss_sec.get('initial_subsidy') or 0)}LL;",
        f"inline constexpr int64_t HALVING_INTERVAL = {int(iss_sec.get('halving_interval') or 0)}LL;",
        f'inline constexpr std::string_view VIRTUAL_WORK = "{_c_escape(vw_str)}";',
        f"inline constexpr int64_t VIRTUAL_TOKENS = {int(iss_sec.get('virtual_tokens') or 0)}LL;",
        f"inline constexpr int64_t GRADUATION_TOKENS = {int(iss_sec.get('graduation_tokens') or 0)}LL;",
        f"inline constexpr int64_t TAIL_REWARD = {int(iss_sec.get('tail_reward') or 0)}LL;",
        f"inline constexpr int64_t TAIL_HALVING_INTERVAL = {int(iss_sec.get('tail_halving_interval') or 0)}LL;",
        "",
        "// Anchors (Bitcoin + Qwencoin)",
        f"inline constexpr int32_t BTC_ANCHOR_HEIGHT = {int(anc_sec['btc']['height'])};",
        f'inline constexpr std::string_view BTC_ANCHOR_HASH = "{_c_escape(btc_hash)}";',
        f"inline constexpr uint32_t BTC_ANCHOR_PERIOD_TIME = {int(anc_sec['btc']['period_time'])}U;",
        f"inline constexpr int32_t BTC_CONFS = {int(anc_sec['btc']['confs'])};",
        f"inline constexpr bool BTC_REGTEST = {'true' if anc_sec['btc']['regtest'] else 'false'};",
        f"inline constexpr int32_t QWEN_ANCHOR_HEIGHT = {int(anc_sec['qwen']['height'])};",
        f'inline constexpr std::string_view QWEN_ANCHOR_HASH = "{_c_escape(qwen_hash)}";',
        f"inline constexpr uint32_t QWEN_ANCHOR_PERIOD_TIME = {int(anc_sec['qwen']['period_time'])}U;",
        f"inline constexpr int32_t QWEN_CONFS = {int(anc_sec['qwen']['confs'])};",
        f"inline constexpr bool QWEN_REGTEST = {'true' if anc_sec['qwen']['regtest'] else 'false'};",
        "",
        "// Network identity (ports 0 = derived deterministically from descriptor hash)",
        f"inline constexpr uint16_t NETWORK_P2P_PORT = {int(net_sec.get('p2p_port') or 0)}U;",
        f"inline constexpr uint16_t NETWORK_RPC_PORT = {int(net_sec.get('rpc_port') or 0)}U;",
        f'inline constexpr std::string_view NETWORK_MAGIC = "{_c_escape(net_sec.get("magic") or "")}";',
        "",
        "// Block-1 Bitcoin Inquisition 29.4 Soft-Fork Activations (-1 = inactive)",
    ]
    for op_name in sorted(rules.INQUISITION_OPCODES.keys()):
        op_byte = rules.INQUISITION_OPCODES[op_name]
        h_val = enabled_inq.get(op_name, -1)
        lines.append(
            f"inline constexpr int32_t INQ_ACTIVATE_{op_name} = {h_val}; // 0x{op_byte:02x}"
        )
    lines.extend([
        "} // namespace qwfork::params",
        "#endif // QWFORK_FORK_PARAMS_GENERATED_H",
        "",
    ])
    return "\n".join(lines)


def _render_op_success_header(norm: dict[str, Any]) -> str:
    """Render deterministic declarative C++ header `src/script/op_success_fork_slots.h`."""
    ops_sec = norm["opcodes"]
    default_act = int(ops_sec.get("activation_height", 1))
    slots = sorted(ops_sec.get("op_success_slots", []), key=lambda s: int(s["slot"]))

    lines = [
        "// GENERATED BY qwfork.enforce — TAPSCRIPT OP_SUCCESSx SLOTS ONLY.",
        "// Non-OP_SUCCESS legacy/consensus opcodes CANNOT be redefined here.",
        "#ifndef QWFORK_OP_SUCCESS_FORK_SLOTS_H",
        "#define QWFORK_OP_SUCCESS_FORK_SLOTS_H",
        "#include <array>",
        "#include <cstddef>",
        "#include <cstdint>",
        "#include <string_view>",
        "",
        "namespace qwfork::opcodes {",
        "struct OpSuccessSlotSpec {",
        "    uint8_t slot;",
        "    std::string_view name;",
        "    std::string_view spec_hash;",
        "    int32_t activation_height;",
        "    bool tapscript_softfork_only;",
        "};",
        "",
        "inline constexpr bool IsTapscriptOpSuccess(uint8_t op) {",
        "    return op == 80 || op == 98 || (op >= 126 && op <= 129) ||",
        "           (op >= 131 && op <= 134) || op == 137 || op == 138 ||",
        "           op == 141 || op == 142 || (op >= 149 && op <= 153) ||",
        "           (op >= 187 && op <= 254);",
        "}",
        "",
        f"inline constexpr std::array<OpSuccessSlotSpec, {len(slots)}> FORK_OP_SUCCESS_SLOTS = {{{{",
    ]
    for entry in slots:
        slot = int(entry["slot"])
        sname = entry["name"]
        shash = entry["spec_hash"].lower()
        act = int(entry.get("activation_height", default_act))
        lines.append(f'    {{{slot}, "{sname}", "{shash}", {act}, true}},')
    lines.append("}};")
    for idx, entry in enumerate(slots):
        slot = int(entry["slot"])
        lines.append(
            f'static_assert(IsTapscriptOpSuccess({slot}), "slot {slot} is not a Tapscript OP_SUCCESSx slot");'
        )
        lines.append(
            f'static_assert(FORK_OP_SUCCESS_SLOTS[{idx}].tapscript_softfork_only, "softfork only");'
        )
    lines.extend([
        "} // namespace qwfork::opcodes",
        "#endif // QWFORK_OP_SUCCESS_FORK_SLOTS_H",
        "",
    ])
    return "\n".join(lines)


def _make_new_file_diff(rel_path: str, content: str) -> str:
    """Format a canonical unified diff creating `rel_path` from `/dev/null`."""
    file_lines = content.splitlines()
    count = len(file_lines)
    out = [
        f"diff --git a/{rel_path} b/{rel_path}",
        "new file mode 100644",
        "--- /dev/null",
        f"+++ b/{rel_path}",
        f"@@ -0,0 +1,{count} @@",
    ]
    for ln in file_lines:
        out.append("+" + ln)
    return "\n".join(out) + "\n"


def embed_manifest_bytes(manifest: dict[str, Any]) -> bytes:
    """Encode a fork-delta manifest framed by `QWFORK_DELTA_V2` magic markers for binary embedding."""
    payload = rules.canonical_json(manifest).encode("utf-8")
    return DELTA_MAGIC + payload + DELTA_END_MAGIC


def extract_embedded_manifest(data: bytes) -> dict[str, Any]:
    """Extract and strictly parse the single `QWFORK_DELTA_V2` embedded manifest from binary bytes."""
    first = data.find(DELTA_MAGIC)
    if first < 0:
        raise EnforcementError("missing embedded QWFORK_DELTA_V2 manifest marker")
    second = data.find(DELTA_MAGIC, first + len(DELTA_MAGIC))
    if second >= 0:
        raise EnforcementError("ambiguous multiple QWFORK_DELTA_V2 manifest markers in binary")
    start = first + len(DELTA_MAGIC)
    end = data.find(DELTA_END_MAGIC, start)
    if end < 0:
        raise EnforcementError("unterminated QWFORK_DELTA_V2 manifest marker in binary")
    raw = data[start:end]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise EnforcementError(f"embedded manifest is not valid UTF-8: {exc}") from None

    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise EnforcementError(f"embedded manifest contains duplicate JSON key {k!r}")
            out[k] = v
        return out

    def _no_const(tok: str) -> Any:
        raise EnforcementError(f"embedded manifest contains invalid JSON constant {tok!r}")

    try:
        obj = json.loads(text, object_pairs_hook=_no_dups, parse_constant=_no_const)
    except EnforcementError:
        raise
    except ValueError as exc:
        raise EnforcementError(f"embedded manifest is not valid JSON: {exc}") from None
    if not isinstance(obj, dict):
        raise EnforcementError("embedded manifest root must be a JSON object")
    return obj


def generate_delta(descriptor: dict[str, Any]) -> dict[str, Any]:
    """Deterministically generate a soft-fork-only delta manifest & unified patch.

    Targets ONLY `ALLOWLISTED_DELTA_FILES` on top of pinned Bitcoin Inquisition 29.4 + hashfun.
    Raises `EnforcementError` if the descriptor fails validation or repo pins are corrupted.
    """
    validation = rules.validate_rules(descriptor)
    if not validation["ok"]:
        raise EnforcementError("cannot generate delta for invalid descriptor: " + "; ".join(validation["errors"]))

    norm = validation["rules"]
    desc_hash = validation["descriptor_hash"]
    base_info = pinned_base()
    if base_info["repo_pin_mismatches"]:
        raise EnforcementError(
            "pinned base integrity check failed: " + "; ".join(base_info["repo_pin_mismatches"])
        )

    params_hdr = _render_fork_params_header(norm, desc_hash, base_info)
    slots_hdr = _render_op_success_header(norm)

    btc_hdr = bytes.fromhex(norm["anchors"]["btc"]["header"])
    qwen_hdr = bytes.fromhex(norm["anchors"]["qwen"]["header"])
    anchors_summary = {
        "btc": {
            "height": norm["anchors"]["btc"]["height"],
            "block_hash": hashlib.sha256(hashlib.sha256(btc_hdr).digest()).digest()[::-1].hex(),
            "period_time": norm["anchors"]["btc"]["period_time"],
            "confs": norm["anchors"]["btc"]["confs"],
            "regtest": norm["anchors"]["btc"]["regtest"],
        },
        "qwen": {
            "height": norm["anchors"]["qwen"]["height"],
            "block_hash": hashlib.sha256(hashlib.sha256(qwen_hdr).digest()).digest()[::-1].hex(),
            "period_time": norm["anchors"]["qwen"]["period_time"],
            "confs": norm["anchors"]["qwen"]["confs"],
            "regtest": norm["anchors"]["qwen"]["regtest"],
        },
    }

    base_summary = {
        "inquisition_version": base_info["inquisition"]["version"],
        "inquisition_tag": base_info["inquisition"]["tag"],
        "hashfun_pkg": base_info["hashfun"]["package_line"],
        "hashfun_sha256": base_info["hashfun"]["sha256"],
        "base_digest": base_info["base_digest"],
    }

    manifest_file_body = {
        "schema": DELTA_SCHEMA,
        "base": base_summary,
        "descriptor_hash": desc_hash,
        "ticker": norm["ticker"],
        "hrp": norm["hrp"],
        "pow": norm["pow"],
        "issuance": {
            "mode": norm["issuance"]["mode"],
            "premint": 0,
            "creator_fee_bps": norm["issuance"]["creator_fee_bps"],
            "max_supply": norm["issuance"]["max_supply"],
            "initial_subsidy": norm["issuance"]["initial_subsidy"],
            "halving_interval": norm["issuance"]["halving_interval"],
            "virtual_work": norm["issuance"]["virtual_work"],
            "virtual_tokens": norm["issuance"]["virtual_tokens"],
            "graduation_tokens": norm["issuance"]["graduation_tokens"],
            "tail_reward": norm["issuance"]["tail_reward"],
            "tail_halving_interval": norm["issuance"]["tail_halving_interval"],
        },
        "opcodes": norm["opcodes"],
        "anchors": anchors_summary,
        "mining_enabled": False,
        "header_hashes": {
            "src/kernel/fork_params_generated.h": hashlib.sha256(params_hdr.encode("utf-8")).hexdigest(),
            "src/script/op_success_fork_slots.h": hashlib.sha256(slots_hdr.encode("utf-8")).hexdigest(),
        },
    }
    manifest_json_text = json.dumps(manifest_file_body, sort_keys=True, indent=2) + "\n"

    file_contents = {
        "fork-delta-manifest.json": manifest_json_text,
        "src/kernel/fork_params_generated.h": params_hdr,
        "src/script/op_success_fork_slots.h": slots_hdr,
    }
    files = sorted(file_contents.keys())
    patch_text = "".join(_make_new_file_diff(f, file_contents[f]) for f in files)
    patch_sha256 = hashlib.sha256(patch_text.encode("utf-8")).hexdigest()

    manifest = {
        **manifest_file_body,
        "files": {f: hashlib.sha256(file_contents[f].encode("utf-8")).hexdigest() for f in files},
        "patch_sha256": patch_sha256,
    }
    delta_hash = rules.canonical_sha256(manifest)
    manifest["delta_hash"] = delta_hash

    return {
        "ok": True,
        "base": base_info,
        "descriptor_hash": desc_hash,
        "delta_hash": delta_hash,
        "manifest": manifest,
        "patch": patch_text,
        "files": files,
    }


def _normalize_diff_path(raw_path: str) -> tuple[str | None, str | None]:
    """Normalize a path from a unified diff header, returning (clean_path, violation_reason)."""
    p = raw_path.split("\t", 1)[0].strip()
    if p == "/dev/null":
        return "/dev/null", None
    if p.startswith('"') or p.endswith('"'):
        return None, f"quoted/escaped diff path is forbidden: {raw_path!r}"
    if "\x00" in p or "\\" in p:
        return None, f"invalid path separator or NUL byte in diff path: {p!r}"
    if p.startswith("a/") or p.startswith("b/"):
        p = p[2:]
    if p.startswith("/"):
        return None, f"absolute path in diff is forbidden: {p!r}"
    parts = p.split("/")
    if any(seg in ("", ".", "..") for seg in parts):
        return None, f"path traversal or non-canonical path in diff: {p!r}"
    return "/".join(parts), None


def _classify_forbidden_path(clean_path: str) -> str:
    for prefix, desc in FORBIDDEN_BASE_CATEGORIES:
        if clean_path == prefix or clean_path.startswith(prefix):
            return f"forbidden base file modified ({desc}): {clean_path}"
    return f"unauthorized file outside soft-fork allowlist: {clean_path}"


def _parse_unified_diff(patch_text: str) -> tuple[list[dict[str, Any]], list[str]]:
    """Parse a unified diff strictly, collecting file blocks and structural/smuggling violations."""
    violations: list[str] = []
    if not isinstance(patch_text, str) or not patch_text.strip():
        return [], ["empty or non-string patch text"]
    if "\x00" in patch_text:
        return [], ["NUL byte detected in patch text"]

    lines = patch_text.replace("\r\n", "\n").split("\n")
    if lines and lines[-1] == "":
        lines = lines[:-1]

    blocks: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    in_hunk = False
    hunk_old_rem = 0
    hunk_new_rem = 0

    def finish_hunk() -> None:
        nonlocal in_hunk, hunk_old_rem, hunk_new_rem
        if in_hunk and (hunk_old_rem != 0 or hunk_new_rem != 0):
            violations.append(
                f"hunk line-count mismatch in {cur['path'] if cur else '<unknown>'}: "
                f"remaining old={hunk_old_rem}, new={hunk_new_rem}"
            )
        in_hunk = False
        hunk_old_rem = 0
        hunk_new_rem = 0

    def start_block(git_a: str | None = None, git_b: str | None = None) -> dict[str, Any]:
        nonlocal cur
        finish_hunk()
        blk: dict[str, Any] = {
            "git_a": git_a,
            "git_b": git_b,
            "old_path": None,
            "new_path": None,
            "path": None,
            "hunks": [],
            "added": [],
            "removed": [],
        }
        blocks.append(blk)
        cur = blk
        return blk

    i = 0
    while i < len(lines):
        ln = lines[i]

        # If currently consuming hunk lines, consume exact counts before accepting new file headers.
        if in_hunk and (hunk_old_rem > 0 or hunk_new_rem > 0):
            if ln.startswith("+"):
                hunk_new_rem -= 1
                assert cur is not None
                cur["added"].append(ln[1:])
                cur["hunks"][-1]["lines"].append(ln)
                i += 1
                continue
            if ln.startswith("-"):
                hunk_old_rem -= 1
                assert cur is not None
                cur["removed"].append(ln[1:])
                cur["hunks"][-1]["lines"].append(ln)
                i += 1
                continue
            if ln.startswith(" "):
                hunk_old_rem -= 1
                hunk_new_rem -= 1
                assert cur is not None
                cur["hunks"][-1]["lines"].append(ln)
                i += 1
                continue
            if ln == r"\ No newline at end of file":
                i += 1
                continue
            # Unexpected line inside hunk (premature termination or smuggled header)
            finish_hunk()
            violations.append(f"malformed hunk line at line {i + 1}: {ln[:80]!r}")

        if in_hunk and hunk_old_rem == 0 and hunk_new_rem == 0:
            if ln == r"\ No newline at end of file":
                i += 1
                continue
            finish_hunk()

        # File-level headers
        if ln.startswith("diff --git "):
            parts = ln[len("diff --git "):].split(" ")
            if len(parts) != 2:
                violations.append(f"malformed diff --git header at line {i + 1}: {ln!r}")
                start_block()
            else:
                pa, err_a = _normalize_diff_path(parts[0])
                pb, err_b = _normalize_diff_path(parts[1])
                if err_a:
                    violations.append(err_a)
                if err_b:
                    violations.append(err_b)
                blk = start_block(pa, pb)
                blk["path"] = pb or pa
                if pa and pb and pa != pb:
                    violations.append(f"file rename in diff is forbidden: {pa} -> {pb}")
            i += 1
            continue

        if ln.startswith(("rename from ", "rename to ", "copy from ", "copy to ")):
            violations.append(f"file rename/copy header is forbidden: {ln}")
            i += 1
            continue

        if ln.startswith(("GIT binary patch", "Binary files ")):
            violations.append(f"binary patch smuggling is forbidden: {ln}")
            i += 1
            continue

        if ln.startswith(("new file mode ", "old mode ", "new mode ", "deleted file mode ")):
            mode = ln.rsplit(" ", 1)[-1].strip()
            if ln.startswith("deleted file mode "):
                violations.append(f"file deletion in soft-fork delta is forbidden: {ln}")
            elif mode not in ("100644", "100755"):
                violations.append(f"forbidden file mode {mode!r} (symlinks/submodules prohibited)")
            i += 1
            continue

        if ln.startswith("index "):
            i += 1
            continue

        if ln.startswith("--- "):
            if cur is None or cur["old_path"] is not None or cur["hunks"]:
                start_block()
            assert cur is not None
            old_p, err = _normalize_diff_path(ln[4:])
            if err:
                violations.append(err)
            cur["old_path"] = old_p
            if old_p and old_p != "/dev/null" and cur["path"] is None:
                cur["path"] = old_p
            i += 1
            continue

        if ln.startswith("+++ "):
            if cur is None or cur["old_path"] is None or cur["new_path"] is not None:
                violations.append(f"orphan '+++' header at line {i + 1}: {ln!r}")
                start_block()
            assert cur is not None
            new_p, err = _normalize_diff_path(ln[4:])
            if err:
                violations.append(err)
            cur["new_path"] = new_p
            if new_p and new_p != "/dev/null":
                cur["path"] = new_p
            elif cur["old_path"] and cur["old_path"] != "/dev/null":
                cur["path"] = cur["old_path"]
            # Check header consistency against diff --git
            if cur["git_b"] and new_p and new_p != "/dev/null" and new_p != cur["git_b"]:
                violations.append(f"diff path mismatch: diff --git {cur['git_b']!r} vs +++ {new_p!r}")
            if cur["old_path"] and cur["old_path"] != "/dev/null" and new_p and new_p != "/dev/null" and cur["old_path"] != new_p:
                violations.append(f"diff path mismatch: --- {cur['old_path']!r} vs +++ {new_p!r}")
            i += 1
            continue

        m = _HUNK_HDR_RE.match(ln)
        if m:
            if cur is None or cur["old_path"] is None or cur["new_path"] is None:
                violations.append(f"hunk header without file header at line {i + 1}")
                i += 1
                continue
            old_cnt = int(m.group(2)) if m.group(2) is not None else 1
            new_cnt = int(m.group(4)) if m.group(4) is not None else 1
            in_hunk = True
            hunk_old_rem = old_cnt
            hunk_new_rem = new_cnt
            cur["hunks"].append({"header": ln, "old_count": old_cnt, "new_count": new_cnt, "lines": []})
            i += 1
            continue

        if ln.startswith("diff -"):
            # Plain diff -u / -Naur command line header
            start_block()
            i += 1
            continue

        # Any unexpected stray text outside hunks -> fail closed
        violations.append(f"unexpected non-diff line at line {i + 1}: {ln[:80]!r}")
        i += 1

    finish_hunk()
    if not blocks:
        violations.append("no file diffs found in patch text")
    return blocks, violations


def audit_delta(patch_text: str, descriptor: dict[str, Any]) -> dict[str, Any]:
    """Audit a unified diff against the descriptor and base-unfuckability invariants.

    FAILS CLOSED if:
      - descriptor is invalid or pinned repo base is compromised
      - patch_text is empty, malformed, contains path traversal / binary / rename / symlink smuggling
      - ANY hunk touches a file outside `ALLOWLISTED_DELTA_FILES`
      - ANY added/removed line violates a base consensus invariant (supply cap, signature/BIP340/
        Taproot verification, PoW verification, non-OP_SUCCESS opcode rewrite, premint, mining)
      - patch_text deviates by even 1 character from `generate_delta(descriptor)["patch"]`

    Returns:
        {"ok": bool, "violations": list[str], "checked_files": list[str], "delta_hash": str}
    """
    violations: list[str] = []
    checked_files: list[str] = []

    blocks, parse_violations = _parse_unified_diff(patch_text)
    violations.extend(parse_violations)

    seen_files: list[str] = []
    for blk in blocks:
        path = blk.get("path") or blk.get("new_path") or blk.get("old_path")
        if not path or path == "/dev/null":
            violations.append("diff block missing valid target file path")
            continue
        if path in seen_files:
            violations.append(f"duplicate diff section for file {path!r}")
        else:
            seen_files.append(path)
        checked_files.append(path)

        if path not in ALLOWLISTED_DELTA_FILES:
            violations.append(_classify_forbidden_path(path))
        if blk.get("old_path") not in ("/dev/null", None):
            violations.append(f"modifying existing base file {blk['old_path']!r} is forbidden (soft-fork delta must only emit allowlisted generated files)")
        if blk.get("removed"):
            violations.append(f"deleting lines in {path!r} is forbidden in a soft-fork-only delta")
        if not blk.get("hunks"):
            violations.append(f"diff block for {path!r} contains no hunks")

        # Inspect every added and removed line for consensus-invariant tampering
        for line_kind, content_lines in (("added", blk.get("added", [])), ("removed", blk.get("removed", []))):
            for content_line in content_lines:
                for pat, reason in _FORBIDDEN_HUNK_PATTERNS:
                    if pat.search(content_line):
                        violations.append(f"{path} ({line_kind}): {reason}")
                if path == "src/kernel/fork_params_generated.h":
                    if re.search(r"\breturn\b", content_line):
                        violations.append(
                            f"{path} ({line_kind}): executable return statement forbidden in declarative parameter header"
                        )
                if path == "src/script/op_success_fork_slots.h":
                    for slot_m in _SLOT_STRUCT_RE.finditer(content_line):
                        slot_num = int(slot_m.group(1))
                        op_name = slot_m.group(2)
                        if not rules.is_op_success_slot(slot_num):
                            violations.append(
                                f"{path}: non-OP_SUCCESS opcode slot {slot_num} ({op_name}) rewrite attempted"
                            )
                        if op_name in rules.RESERVED_OPCODE_NAMES:
                            violations.append(
                                f"{path}: reserved consensus opcode name {op_name!r} hijack attempted"
                            )

    # Validate descriptor and compare exact canonical delta
    val = rules.validate_rules(descriptor)
    if not val["ok"]:
        violations.extend(f"descriptor: {e}" for e in val["errors"])
        patch_digest = hashlib.sha256(
            patch_text.encode("utf-8") if isinstance(patch_text, str) else b""
        ).hexdigest()
        return {
            "ok": False,
            "violations": _dedup_preserve_order(violations),
            "checked_files": sorted(set(checked_files)),
            "delta_hash": patch_digest,
        }

    try:
        expected = generate_delta(descriptor)
    except EnforcementError as exc:
        violations.append(str(exc))
        patch_digest = hashlib.sha256(
            patch_text.encode("utf-8") if isinstance(patch_text, str) else b""
        ).hexdigest()
        return {
            "ok": False,
            "violations": _dedup_preserve_order(violations),
            "checked_files": sorted(set(checked_files)),
            "delta_hash": patch_digest,
        }

    normalized_input = patch_text.replace("\r\n", "\n") if isinstance(patch_text, str) else ""
    if normalized_input != expected["patch"]:
        violations.append("delta patch deviates from the descriptor's deterministic soft-fork delta")

    dedup_violations = _dedup_preserve_order(violations)
    ok = len(dedup_violations) == 0
    return {
        "ok": ok,
        "violations": dedup_violations,
        "checked_files": sorted(set(checked_files)),
        "delta_hash": expected["delta_hash"] if ok else hashlib.sha256(normalized_input.encode("utf-8")).hexdigest(),
    }


def _dedup_preserve_order(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for x in items:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def _parse_sha256sums(sha256sums: Any) -> dict[str, str]:
    """Parse SHA256SUMS from a dict, a file Path/path-string, or multiline SHA256SUMS text."""
    if sha256sums is None:
        return {}
    if isinstance(sha256sums, dict):
        out: dict[str, str] = {}
        for k, v in sha256sums.items():
            if not isinstance(k, str) or not isinstance(v, str) or not _HEX64_RE.fullmatch(v):
                raise EnforcementError(f"invalid SHA256SUMS dict entry: {k!r}: {v!r}")
            out[k] = v.lower()
        return out
    if isinstance(sha256sums, Path):
        try:
            is_f = sha256sums.is_file()
        except (OSError, ValueError):
            is_f = False
        if not is_f:
            raise EnforcementError(f"SHA256SUMS file not found: {sha256sums}")
        text = sha256sums.read_text(encoding="utf-8")
    elif isinstance(sha256sums, str):
        if "\n" not in sha256sums and not _SHA256SUM_LINE_RE.match(sha256sums.strip()):
            try:
                p = Path(sha256sums)
                is_f = p.is_file()
            except (OSError, ValueError):
                is_f = False
            if is_f:
                text = p.read_text(encoding="utf-8")
            else:
                raise EnforcementError(f"SHA256SUMS path not found or unparseable: {sha256sums[:120]!r}")
        else:
            text = sha256sums
    else:
        raise EnforcementError("sha256sums must be a dict, Path, or SHA256SUMS text")

    entries: dict[str, str] = {}
    for line_no, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        m = _SHA256SUM_LINE_RE.match(line)
        if not m:
            raise EnforcementError(f"malformed SHA256SUMS line {line_no}: {raw_line!r}")
        digest, fname = m.group(1).lower(), m.group(2).strip()
        if fname.startswith("./"):
            fname = fname[2:]
        entries[fname] = digest
    return entries


def _unwrap_manifest(expected_manifest: Any) -> dict[str, Any] | None:
    if not isinstance(expected_manifest, dict):
        return None
    if (
        "manifest" in expected_manifest
        and isinstance(expected_manifest["manifest"], dict)
        and "schema" not in expected_manifest
    ):
        return expected_manifest["manifest"]
    return expected_manifest


def scan_binary(
    binary_path: str | Path,
    expected_manifest: dict[str, Any],
    sha256sums: dict[str, str] | str | Path | None = None,
) -> dict[str, Any]:
    """Scan a built node binary/artifact against SHA256SUMS, embedded manifest, base pins, and tamper rules.

    Returns:
        {"ok": bool, "path": str, "sha256": str, "checks": list[dict], "violations": list[str]}
    """
    path = Path(binary_path)
    checks: list[dict[str, Any]] = []
    violations: list[str] = []

    def record(name: str, ok: bool, detail: str) -> None:
        checks.append({"check": name, "ok": bool(ok), "detail": detail})
        if not ok:
            violations.append(f"{name}: {detail}")

    # 1. File readable and non-empty
    try:
        exists = path.is_file()
    except (OSError, ValueError):
        exists = False
    if not exists:
        record("file_exists", False, f"binary not found: {path}")
        return {"ok": False, "path": str(path), "sha256": "", "checks": checks, "violations": violations}
    data = path.read_bytes()
    actual_sha = hashlib.sha256(data).hexdigest()
    if len(data) == 0:
        record("file_non_empty", False, "binary file is empty (0 bytes)")
        return {"ok": False, "path": str(path), "sha256": actual_sha, "checks": checks, "violations": violations}
    record("file_exists", True, f"{len(data)} bytes, sha256={actual_sha[:16]}..")

    # 2. Expected manifest integrity & pinned base check
    exp = _unwrap_manifest(expected_manifest)
    base_info = pinned_base()
    if not exp or not isinstance(exp, dict):
        record("expected_manifest", False, "expected_manifest must be a valid delta manifest dict")
        return {"ok": False, "path": str(path), "sha256": actual_sha, "checks": checks, "violations": violations}

    exp_errs: list[str] = []
    for req_k in (
        "schema", "descriptor_hash", "delta_hash", "base", "ticker", "hrp",
        "pow", "issuance", "opcodes", "anchors", "files", "header_hashes", "patch_sha256",
    ):
        if req_k not in exp:
            exp_errs.append(f"missing {req_k!r}")
    if exp.get("mining_enabled") is not False:
        exp_errs.append("expected_manifest has mining_enabled != false")
    if isinstance(exp.get("issuance"), dict) and exp["issuance"].get("premint") != 0:
        exp_errs.append("expected_manifest has nonzero premint")
    exp_base = exp.get("base") if isinstance(exp.get("base"), dict) else {}
    if exp_base.get("hashfun_sha256") != base_info["hashfun"]["sha256"]:
        exp_errs.append(
            f"expected_manifest hashfun_sha256 ({exp_base.get('hashfun_sha256')!r}) "
            f"does not match pin ({base_info['hashfun']['sha256']!r})"
        )
    if exp_base.get("base_digest") != base_info["base_digest"]:
        exp_errs.append("expected_manifest base_digest does not match pinned base")
    if exp_base.get("inquisition_version") != PINNED_INQUISITION["version"]:
        exp_errs.append(
            f"expected_manifest inquisition_version ({exp_base.get('inquisition_version')!r}) != {PINNED_INQUISITION['version']!r}"
        )
    exp_files = exp.get("files")
    if not isinstance(exp_files, dict) or not exp_files:
        exp_errs.append("expected_manifest.files must be a non-empty dict of allowlisted file hashes")
    elif not set(exp_files.keys()).issubset(ALLOWLISTED_DELTA_FILES):
        bad_files = sorted(set(exp_files.keys()) - ALLOWLISTED_DELTA_FILES)
        exp_errs.append(f"expected_manifest.files contains forbidden paths: {bad_files}")
    exp_cmp = {k: v for k, v in exp.items() if k != "binary_sha256"}
    exp_body = {k: v for k, v in exp_cmp.items() if k != "delta_hash"}
    if not exp_errs:
        try:
            computed_exp_dh = rules.canonical_sha256(exp_body)
            if exp_cmp.get("delta_hash") != computed_exp_dh:
                exp_errs.append(
                    f"expected_manifest delta_hash ({exp_cmp.get('delta_hash')!r}) "
                    f"does not match canonical hash ({computed_exp_dh!r})"
                )
        except rules.RuleError as exc:
            exp_errs.append(f"expected_manifest not canonical JSON: {exc}")
    record("base_pin", not exp_errs, "matches pinned Inquisition 29.4 + hashfun" if not exp_errs else "; ".join(exp_errs))

    # 3. SHA256SUMS verification (when provided)
    if sha256sums is not None:
        try:
            sums = _parse_sha256sums(sha256sums)
            want_sha = sums.get(path.name) or sums.get(str(path))
            if want_sha is None:
                # Also match entries whose basename equals path.name
                matches = [v for k, v in sums.items() if Path(k).name == path.name]
                if len(matches) == 1:
                    want_sha = matches[0]
            if want_sha is None:
                record("sha256sums", False, f"{path.name!r} is not listed in SHA256SUMS")
            elif actual_sha != want_sha:
                record("sha256sums", False, f"SHA256SUMS mismatch: got {actual_sha}, expected {want_sha}")
            else:
                record("sha256sums", True, f"matches SHA256SUMS ({actual_sha[:16]}..)")
        except EnforcementError as exc:
            record("sha256sums", False, str(exc))

    # Optional direct binary_sha256 pin inside expected_manifest
    if isinstance(exp.get("binary_sha256"), str):
        want_bin = exp["binary_sha256"].lower()
        if actual_sha != want_bin:
            record("manifest_binary_sha256", False, f"binary sha256 {actual_sha} != manifest binary_sha256 {want_bin}")
        else:
            record("manifest_binary_sha256", True, f"matches manifest binary_sha256 ({actual_sha[:16]}..)")

    # 4. Embedded QWFORK_DELTA_V2 manifest extraction & field-by-field verification
    try:
        embedded = extract_embedded_manifest(data)
        record("embedded_marker", True, f"found unique {DELTA_SCHEMA} manifest marker")
    except EnforcementError as exc:
        embedded = None
        record("embedded_marker", False, str(exc))

    if embedded is not None:
        emb_errs: list[str] = []
        if embedded.get("schema") != DELTA_SCHEMA:
            emb_errs.append(f"schema {embedded.get('schema')!r} != {DELTA_SCHEMA!r}")
        # Require exact structural match across ALL keys (including files, header_hashes, patch_sha256, and no extra keys)
        extra_keys = sorted(set(embedded.keys()) - set(exp_cmp.keys()))
        missing_keys = sorted(set(exp_cmp.keys()) - set(embedded.keys()))
        if extra_keys:
            emb_errs.append(f"embedded manifest contains unexpected extra keys: {extra_keys}")
        if missing_keys:
            emb_errs.append(f"embedded manifest missing required keys: {missing_keys}")
        for key in sorted(set(exp_cmp.keys()) & set(embedded.keys())):
            if embedded.get(key) != exp_cmp.get(key):
                emb_errs.append(f"embedded {key} does not match expected manifest")
        # Verify delta_hash cryptographic self-consistency over the full embedded manifest body
        emb_body = {k: v for k, v in embedded.items() if k != "delta_hash"}
        try:
            computed_emb_dh = rules.canonical_sha256(emb_body)
            if embedded.get("delta_hash") != computed_emb_dh:
                emb_errs.append(
                    f"embedded delta_hash ({embedded.get('delta_hash')!r}) fails self-consistency check ({computed_emb_dh!r})"
                )
        except rules.RuleError as exc:
            emb_errs.append(f"embedded manifest not canonical JSON: {exc}")
        emb_files = embedded.get("files")
        if not isinstance(emb_files, dict) or not set(emb_files.keys()).issubset(ALLOWLISTED_DELTA_FILES):
            emb_errs.append("embedded manifest.files contains forbidden or invalid paths")
        if embedded.get("mining_enabled") is not False:
            emb_errs.append("embedded manifest has mining_enabled != false")
        if not isinstance(embedded.get("issuance"), dict) or embedded["issuance"].get("premint") != 0:
            emb_errs.append("embedded manifest violates premint == 0")
        emb_base = embedded.get("base") if isinstance(embedded.get("base"), dict) else {}
        if emb_base.get("hashfun_sha256") != base_info["hashfun"]["sha256"]:
            emb_errs.append("embedded package hash does not match pinned HASHFUNPKG")
        if emb_base.get("base_digest") != base_info["base_digest"]:
            emb_errs.append("embedded base_digest does not match pinned base")
        record(
            "embedded_manifest_match",
            not emb_errs,
            f"delta_hash={embedded.get('delta_hash', '')[:16]}.. verified" if not emb_errs else "; ".join(emb_errs),
        )

    # 5. Forbidden tamper marker scan
    tamper_hits: list[str] = []
    for marker, reason in _FORBIDDEN_BINARY_MARKERS:
        if marker in data:
            tamper_hits.append(reason)
    # Check for native SHA-256 leakage ONLY on compiled_sha256 model-hash forks (mirrors tests/check_binary.py)
    pow_cfg = exp.get("pow") if isinstance(exp.get("pow"), dict) else {}
    qwork_mode = str(pow_cfg.get("qwork_mode") or "").lower()
    if pow_cfg.get("mode") == "model_hash" and "compiled_sha256" in qwork_mode:
        if _SHA256_K_PACKED_LE in data:
            tamper_hits.append("native SHA-256 32-bit round-constant table detected in compiled_sha256 binary")
        for tag, word in _SECP_MIDSTATE_WORDS.items():
            if struct.pack("<I", word) in data:
                tamper_hits.append(f"hard-coded libsecp256k1 midstate ({tag}) detected in compiled_sha256 binary")

    record(
        "tamper_scan",
        not tamper_hits,
        "no forbidden tamper patterns detected" if not tamper_hits else "; ".join(tamper_hits),
    )

    dedup_violations = _dedup_preserve_order(violations)
    ok = len(dedup_violations) == 0 and all(c["ok"] for c in checks)
    return {
        "ok": ok,
        "path": str(path),
        "sha256": actual_sha,
        "descriptor_hash": embedded.get("descriptor_hash", "") if embedded else "",
        "delta_hash": embedded.get("delta_hash", "") if embedded else "",
        "checks": checks,
        "violations": dedup_violations,
    }


def admit_fork(
    descriptor: dict[str, Any],
    package_hash: str,
    anchors_verified: bool,
    delta_audit: dict[str, Any],
    binary_scan: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Node-admission gate: refuse any fork whose base, package hash, anchors, delta, or binary fail.

    "Change the base and you're not in the network."

    Returns:
        {"admitted": bool, "ok": bool, "descriptor_hash": str, "reasons": list[str], "checks": list[dict]}
    """
    checks: list[dict[str, Any]] = []
    reasons: list[str] = []

    def record(name: str, ok: bool, detail: str) -> None:
        checks.append({"check": name, "ok": bool(ok), "detail": detail})
        if not ok:
            reasons.append(f"{name}: {detail}")

    # 1. Soft-fork rules validation
    val = rules.validate_rules(descriptor)
    desc_hash = val.get("descriptor_hash", "")
    if val["ok"]:
        record("rules", True, f"descriptor {desc_hash[:16]}.. passes all soft-fork rules")
    else:
        record("rules", False, "; ".join(val["errors"]))

    # 2. Pinned base & package_hash verification
    base_info = pinned_base()
    want_pkg_sha = base_info["hashfun"]["sha256"]
    if base_info["repo_pin_mismatches"]:
        record("repo_base_pins", False, "; ".join(base_info["repo_pin_mismatches"]))
    else:
        record("repo_base_pins", True, f"base_digest={base_info['base_digest'][:16]}..")

    if not isinstance(package_hash, str) or not _HEX64_RE.fullmatch(package_hash):
        record("package_hash", False, f"invalid package_hash {package_hash!r}; expected 64-hex SHA-256")
    elif package_hash.lower() != want_pkg_sha:
        record(
            "package_hash",
            False,
            f"package_hash {package_hash.lower()} does not match pinned HASHFUNPKG {want_pkg_sha}",
        )
    else:
        record("package_hash", True, f"matches pinned HASHFUNPKG ({want_pkg_sha[:16]}..)")

    # 3. Anchors verification (BTC + QWEN)
    if anchors_verified is True:
        record("anchors_verified", True, "Bitcoin and Qwencoin anchors verified against chains")
    else:
        record(
            "anchors_verified",
            False,
            f"BTC and QWEN anchors are not verified (got {anchors_verified!r}); strict bool True required",
        )

    # 4. Delta audit verification (bound to THIS descriptor's expected delta_hash!)
    expected_delta_hash: str | None = None
    if val["ok"] and not base_info["repo_pin_mismatches"]:
        try:
            expected_delta_hash = generate_delta(descriptor)["delta_hash"]
        except EnforcementError as exc:
            record("delta_generation", False, str(exc))

    if not isinstance(delta_audit, dict):
        record("delta_audit", False, "delta_audit must be a dict returned by audit_delta()")
    else:
        da_ok = delta_audit.get("ok") is True
        da_violations = delta_audit.get("violations")
        da_hash = delta_audit.get("delta_hash")
        if not da_ok or da_violations:
            detail = "; ".join(da_violations) if isinstance(da_violations, list) and da_violations else "delta audit failed"
            record("delta_audit", False, detail)
        elif not isinstance(da_hash, str) or not _HEX64_RE.fullmatch(da_hash):
            record("delta_audit", False, f"delta_audit missing valid 64-hex delta_hash (got {da_hash!r})")
        elif expected_delta_hash is not None and da_hash.lower() != expected_delta_hash:
            record(
                "delta_audit",
                False,
                f"delta_audit delta_hash ({da_hash!r}) does not match this descriptor's delta ({expected_delta_hash!r})",
            )
        else:
            record("delta_audit", True, f"soft-fork delta verified (delta_hash={str(da_hash)[:16]}..)")

    # 5. Binary scan verification (optional unless provided; when provided MUST pass cleanly and bind to this fork)
    if binary_scan is not None:
        if not isinstance(binary_scan, dict):
            record("binary_scan", False, "binary_scan must be a dict returned by scan_binary()")
        else:
            bs_ok = binary_scan.get("ok") is True
            bs_violations = binary_scan.get("violations")
            bs_desc = binary_scan.get("descriptor_hash")
            bs_delta = binary_scan.get("delta_hash")
            if not bs_ok or bs_violations:
                detail = "; ".join(bs_violations) if isinstance(bs_violations, list) and bs_violations else "binary scan failed"
                record("binary_scan", False, detail)
            elif not isinstance(bs_desc, str) or not _HEX64_RE.fullmatch(bs_desc):
                record("binary_scan", False, f"binary_scan missing valid 64-hex descriptor_hash (got {bs_desc!r})")
            elif desc_hash and bs_desc.lower() != desc_hash:
                record(
                    "binary_scan",
                    False,
                    f"binary_scan descriptor_hash ({bs_desc!r}) does not match fork descriptor ({desc_hash!r})",
                )
            elif not isinstance(bs_delta, str) or not _HEX64_RE.fullmatch(bs_delta):
                record("binary_scan", False, f"binary_scan missing valid 64-hex delta_hash (got {bs_delta!r})")
            elif expected_delta_hash is not None and bs_delta.lower() != expected_delta_hash:
                record(
                    "binary_scan",
                    False,
                    f"binary_scan delta_hash ({bs_delta!r}) does not match fork delta ({expected_delta_hash!r})",
                )
            else:
                record("binary_scan", True, f"binary verified (sha256={str(binary_scan.get('sha256', ''))[:16]}..)")

    # 6. Explicit zero-premint and mining-off safety belt
    if val["ok"]:
        norm = val["rules"]
        safe = norm["mining"]["enabled"] is False and norm["issuance"]["premint"] == 0
        record(
            "safety_invariants",
            safe,
            "premint=0 and mining.enabled=false enforced" if safe else "premint or mining invariant failed",
        )

    admitted = len(reasons) == 0 and all(c["ok"] for c in checks)
    return {
        "admitted": admitted,
        "ok": admitted,
        "descriptor_hash": desc_hash,
        "reasons": _dedup_preserve_order(reasons),
        "checks": checks,
    }
