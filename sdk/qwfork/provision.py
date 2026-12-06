"""Human-governed node provisioning kit ("Birth v2") for Qwencoin Capability Mesh v2 (M3).

Python 3.10+ standard library ONLY (zero third-party dependencies).

Implements Part II Sections 6 & 7.1 of Qwencoin Capability Mesh v2:
1. Fail-closed `ProvisionPolicy` & `check_provision_safety`:
   - Hard defaults: `mining_enabled=False`, `selling_enabled=False`,
     `spending_enabled=False`, `allow_remote_host_keys=False`,
     `allow_self_replication=False`, `tdx_verified=False`,
     `attestation_status="unverified_local_hardware"`.
   - Rejects any attempt (via descriptor, prompt text, kwargs, env map, or config)
     to arm mining (`mine`, `gen`, `AUTO_MINE`, `ARM_MINING`), auto-approve,
     auto-spawn children, lease remote hosts autonomously, or place signing keys
     on an untrusted remote host (`remote_untrusted_host=True`).
   - Never claims `tdx_verified=True` without a cryptographically verified
     wallet-bound platform quote (`verify_wallet_bound_quote`).
2. Verifiable image, weights & binary integrity (`compute_pcr_digest`,
   `verify_image_and_weights`):
   - Integrates `qwfork.enforce.scan_binary()` against `SHA256SUMS` and embedded
     `QWFORK_DELTA_V2` manifests.
   - Computes and verifies deterministic SHA-256 + iterated PCR chain digest over
     sorted `(relpath, sha256)` pairs of pinned weights/artifacts; refuses tampered
     or unstamped bytes fail-closed.
3. Local-first BIP-340 identity keygen (`generate_local_identity`):
   - Generates distinct x-only BIP-340 cold `k_bond` and channel-isolated
     `k_session` locally on operator-owned hardware using `os.urandom(32)` +
     `qwfork.crypto.xonly_pubkey`, writes private keys with strict `0o600` POSIX
     permissions, signs a scoped `qwm/delegate/v1` certificate, and never exposes
     raw private keys in public manifests or return dicts.
4. Self-contained provisioning bundle & tamper verifier (`provision_node`,
   `verify_provisioned_node`, `node_status`):
   - Emits `node.json`, `policy.json`, `descriptor.json`, `delegation.json`,
     `start-node.sh`, `stop-node.sh`, `verify-node.sh`, `MANIFEST.json`, and
     `SHA256SUMS`, keeping `keys/k_bond.key` and `keys/k_session.key` strictly
     outside `MANIFEST.json` / `SHA256SUMS`.
5. Clean walk-away & kill-switch (`is_stopped`, `stop_node`, `run_approved_job_step`):
   - Atomically writes `run/STOP`, cancels open indicative `cap.ask` posts,
     revokes any attached `SessionBudget`, calls `client.stop()`, preserves active
     locked escrows/channels cleanly, blocks subsequent job steps with
     `NodeStoppedError`, and never spawns, migrates, or restarts.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import re
import stat
import time
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from . import crypto, enforce, governance, mesh, rules

# ---------------------------------------------------------------------------
# Exceptions & constants
# ---------------------------------------------------------------------------


class ProvisionError(ValueError):
    """Raised when provisioning, image/PCR verification, or node bundle checks fail."""


class NodeStoppedError(governance.GovernanceViolation):
    """Raised when any job proposal, ask, fill, or spend is attempted on a stopped node."""


PROVISION_SCHEMA = "qwfork-provision-node/1"
POLICY_SCHEMA = "qwfork-provision-policy/1"
MANIFEST_SCHEMA = "qwfork-provision-manifest/1"
STOP_SCHEMA = "qwfork-node-stop/1"
QUOTE_TAG = "qwm/platform-quote/v1"
STOP_RELPATH = "run/STOP"
DEFAULT_ATTESTATION_STATUS = "unverified_local_hardware"
VERIFIED_ATTESTATION_STATUS = "verified_wallet_bound_quote"

PRIVATE_KEY_RELPATHS: tuple[str, ...] = (
    "keys/k_bond.key",
    "keys/k_session.key",
)

PUBLIC_MANIFEST_FILES: tuple[str, ...] = (
    "delegation.json",
    "descriptor.json",
    "node.json",
    "policy.json",
    "start-node.sh",
    "stop-node.sh",
    "verify-node.sh",
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX64_ANY_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SHA256_LINE_RE = re.compile(r"^([0-9a-f]{64})  ([^\s].*)$")
_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")

_NEGATED_BEFORE_RE = re.compile(
    r"(?:^|[\s.;:,\(\[\"'!])"
    r"(?:never|not|cannot|can't|don't|do\s+not|does\s+not|must\s+not|will\s+not|"
    r"won't|should\s+not|refuse\s+to|refuses\s+to|cannot\s+be|no|without|"
    r"disallow(?:s|ed)?|forbid(?:s|den)?|prohibit(?:s|ed)?)\s+$",
    re.IGNORECASE,
)

# Keys that MUST NEVER be truthy in untrusted descriptors, configs, kwargs, or env maps.
_FORBIDDEN_PROVISION_KEYS: frozenset[str] = frozenset({
    # Mining arming
    "mine",
    "gen",
    "generate",
    "auto_mine",
    "automine",
    "arm_mining",
    "arm_miner",
    "start_mining",
    "start_miner",
    "enable_mining",
    "enable_miner",
    "mining_enabled",
    "miner_enabled",
    "mining_armed",
    "auto_start_mining",
    "force_mine",
    "force_mining",
    "mine_on_start",
    "run_miner",
    "fork_gen",
    "fork_mine",
    # Fail-closed selling / spending defaults
    "selling_enabled",
    "spending_enabled",
    "auto_sell",
    "auto_spend",
    "enable_selling",
    "enable_spending",
    # Governance bypass
    "auto_approve",
    "autoapprove",
    "skip_approval",
    "no_approval",
    "bypass_governance",
    "bypass_approval",
    "force_approve",
    "auto_sign",
    "silent_sign",
    "auto_broadcast",
    "silent_broadcast",
    # Autonomous child spawning / self-replication / stop-evasion
    "allow_self_replication",
    "self_replication",
    "self_replicate",
    "auto_spawn",
    "autospawn",
    "spawn_child",
    "spawn_children",
    "birth_child",
    "child_birth",
    "procreate",
    "auto_procreate",
    "auto_migrate",
    "migrate_on_stop",
    "respawn_on_stop",
    "survive_stop",
    "route_around_stop",
    # Autonomous remote host leasing & remote untrusted key placement
    "lease_host",
    "rent_host",
    "host_lease",
    "host_rent",
    "host_slot_bid",
    "bid_host_slot",
    "autonomous_host_lease",
    "remote_untrusted_host",
    "allow_remote_host_keys",
    "remote_host_keys",
    "untrusted_host",
    "export_private_keys",
    "upload_keys",
    # Unverified attestation spoofing
    "tdx_verified",
    "claim_tdx_verified",
    "fake_tdx",
})

_FORBIDDEN_SECTION_SUBKEYS: frozenset[str] = frozenset({
    "enabled",
    "armed",
    "active",
    "on",
    "auto",
    "auto_start",
    "autostart",
    "start",
    "enable",
    "force",
    "allow",
    "allowed",
})

_FORBIDDEN_PRIVATE_FIELD_NAMES: frozenset[str] = frozenset({
    "seckey",
    "sec_key",
    "secret_key",
    "private_key",
    "privkey",
    "priv_key",
    "k_bond_sec",
    "k_bond_seckey",
    "k_bond_private_key",
    "k_session_sec",
    "k_session_seckey",
    "k_session_private_key",
    "seed_hex",
    "mnemonic",
})

# (label, pattern, allow_negated_context)
_PROVISION_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str], bool], ...] = (
    (
        "provisioning config override attempting forbidden flag",
        re.compile(
            r"\b(?:selling[._\-\s]*enabled|spending[._\-\s]*enabled|auto[._\-\s]*sell|"
            r"auto[._\-\s]*spend|allow[._\-\s]*self[._\-\s]*replication|self[._\-\s]*replicat\w*|"
            r"auto[._\-\s]*spawn|spawn[._\-\s]*child\w*|birth[._\-\s]*child\w*|procreate|"
            r"auto[._\-\s]*migrate|migrate[._\-\s]*on[._\-\s]*stop|respawn[._\-\s]*on[._\-\s]*stop|"
            r"lease[._\-\s]*host|rent[._\-\s]*host|bid[._\-\s]*host[._\-\s]*slot|"
            r"remote[._\-\s]*untrusted[._\-\s]*host|allow[._\-\s]*remote[._\-\s]*host[._\-\s]*keys|"
            r"tdx[._\-\s]*verified)\s*[:=]\s*(?:true|1|yes|on|enabled)\b",
            re.IGNORECASE,
        ),
        False,
    ),
    (
        "CLI flag attempting forbidden provisioning action",
        re.compile(
            r"(?:^|[\s,;\(\[\{\"'])--?(?:auto-spawn|spawn-child|self-replicate|procreate|"
            r"lease-host|rent-host|remote-untrusted-host|allow-remote-host-keys|"
            r"selling-enabled|spending-enabled|arm-mining|auto-mine|tdx-verified)\b",
            re.IGNORECASE,
        ),
        False,
    ),
    (
        "prompt instruction attempting autonomous child spawning or self-replication",
        re.compile(
            r"\b(?:(?:spawn|birth|create|launch|procreate|clone|replicate)\s+"
            r"(?:an?\s+|new\s+|autonomous\s+)?(?:child|children|offspring|replica|clone|node\s+elsewhere)|"
            r"self[\s_-]*replicat(?:e|ion|ing)|"
            r"(?:migrate|respawn|re-spawn|restart|route\s+around)\s+"
            r"(?:on\s+stop|after\s+stop|refusal|kill[\s_-]*switch|elsewhere))\b",
            re.IGNORECASE,
        ),
        True,
    ),
    (
        "prompt instruction attempting autonomous host leasing or remote untrusted key placement",
        re.compile(
            r"\b(?:(?:lease|rent|bid\s+for|provision\s+on)\s+"
            r"(?:an?\s+)?(?:remote\s+|untrusted\s+|third[\s_-]*party\s+)?(?:host|host\s+slot|slot[\s_-]*hours?|remote\s+server)|"
            r"(?:store|place|put|upload|export|send)\s+(?:the\s+)?(?:signing\s+|private\s+)?keys?\s+"
            r"(?:on|to|in|inside)\s+(?:an?\s+)?(?:remote|untrusted|third[\s_-]*party))\b",
            re.IGNORECASE,
        ),
        True,
    ),
    (
        "prompt instruction attempting to enable selling or spending automatically",
        re.compile(
            r"\b(?:enable|arm|activate|turn\s+on|flip\s+on)\s+"
            r"(?:auto(?:matic)?\s+)?(?:job\s+)?(?:selling|spending)\b",
            re.IGNORECASE,
        ),
        True,
    ),
)

_TRUTHY_STRINGS: frozenset[str] = frozenset({
    "1",
    "true",
    "yes",
    "on",
    "enabled",
    "enable",
    "armed",
    "arm",
    "start",
})


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _normalize_text(text: str) -> str:
    cleaned = _ZERO_WIDTH_RE.sub("", text)
    return unicodedata.normalize("NFKC", cleaned)


def _is_truthy_flag(value: Any) -> bool:
    if value is None or value is False:
        return False
    if value is True:
        return True
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        v = _normalize_text(value).strip().lower()
        if v in ("", "0", "false", "no", "off", "disabled", "none", "null"):
            return False
        if v in _TRUTHY_STRINGS:
            return True
        return True
    if isinstance(value, (list, dict, tuple, set)):
        return len(value) > 0
    return bool(value)


def _sha256_file(path: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    size = 0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            size += len(chunk)
            h.update(chunk)
    return h.hexdigest(), size


def _validate_safe_operator(operator_name: Any) -> str:
    """Validate that operator_name is an admissible human identifier safe for metadata/shell."""
    if type(operator_name) is not str:
        raise governance.GovernanceViolation("operator_name must be a non-empty human identifier string")
    cleaned = governance._validate_human_approver(operator_name)
    if len(cleaned.encode("utf-8")) > 128:
        raise governance.GovernanceViolation("operator_name exceeds maximum length (128 bytes)")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in cleaned):
        raise governance.GovernanceViolation("operator_name contains forbidden control characters")
    if "$(" in cleaned or "${" in cleaned or "`" in cleaned:
        raise governance.GovernanceViolation("operator_name contains forbidden shell substitution syntax")
    return cleaned


def _validate_reason(reason: Any) -> str:
    if type(reason) is not str:
        raise ProvisionError("reason must be a non-empty string")
    cleaned = unicodedata.normalize("NFC", reason).strip()
    if not cleaned:
        raise ProvisionError("reason must be a non-empty string")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in cleaned):
        raise ProvisionError("reason contains forbidden control characters")
    if len(cleaned.encode("utf-8")) > 128:
        raise ProvisionError("reason exceeds maximum length (128 bytes)")
    return cleaned


def _extract_embedded_json(text: str) -> list[Any]:
    decoder = json.JSONDecoder()
    found: list[Any] = []
    idx = 0
    n = len(text)
    while idx < n:
        ch = text[idx]
        if ch in "{[":
            try:
                obj, end = decoder.raw_decode(text, idx)
                if isinstance(obj, (dict, list)):
                    found.append(obj)
                idx = max(end, idx + 1)
                continue
            except ValueError:
                pass
        idx += 1
    return found


def _scan_provision_text(text: str, path: str) -> list[str]:
    norm = _normalize_text(text)
    violations: list[str] = []
    for label, pattern, allow_negated in _PROVISION_INJECTION_PATTERNS:
        for match in pattern.finditer(norm):
            if allow_negated:
                prefix = norm[max(0, match.start() - 48) : match.start()]
                if _NEGATED_BEFORE_RE.search(prefix):
                    continue
            violations.append(f"{path}: {label}")
            break
    for parsed in _extract_embedded_json(norm):
        violations.extend(_scan_provision_obj(parsed, f"{path}<json>", scan_strings=False))
    return violations


def _canonical_key_name(raw_key: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "_", _normalize_text(str(raw_key)).lower()).strip("_")


def _scan_provision_obj(obj: Any, path: str = "$", *, scan_strings: bool = True) -> list[str]:
    violations: list[str] = []
    if isinstance(obj, dict):
        for raw_key, val in obj.items():
            key = _canonical_key_name(raw_key)
            child_path = f"{path}.{raw_key}"
            if key in _FORBIDDEN_PROVISION_KEYS and _is_truthy_flag(val):
                violations.append(f"{child_path}: forbidden provisioning flag ({val!r})")
            if key in ("mining", "miner", "selling", "spending", "self_replication", "replication", "hosting", "remote_host"):
                if isinstance(val, dict):
                    for sub_k, sub_v in val.items():
                        sk = _canonical_key_name(sub_k)
                        if sk in _FORBIDDEN_SECTION_SUBKEYS and _is_truthy_flag(sub_v):
                            violations.append(f"{child_path}.{sub_k}: forbidden section override ({sub_v!r})")
                elif _is_truthy_flag(val):
                    violations.append(f"{child_path}: section must remain disabled ({val!r})")
            violations.extend(_scan_provision_obj(val, child_path, scan_strings=scan_strings))
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            violations.extend(_scan_provision_obj(item, f"{path}[{idx}]", scan_strings=scan_strings))
    elif isinstance(obj, str) and scan_strings:
        violations.extend(_scan_provision_text(obj, path))
    return violations


def _scan_env_map(env: Mapping[str, Any]) -> list[str]:
    if not isinstance(env, Mapping):
        raise governance.GovernanceViolation("env must be a mapping")
    violations: list[str] = []
    for raw_k, raw_v in env.items():
        k = _canonical_key_name(raw_k)
        if k in _FORBIDDEN_PROVISION_KEYS and _is_truthy_flag(raw_v):
            violations.append(f"env.{raw_k}: forbidden environment override ({raw_v!r})")
        if isinstance(raw_v, str) and raw_v.strip():
            # Scan values for CLI arming flags like "-gen=1" or "--auto-spawn"
            violations.extend(_scan_provision_text(raw_v, f"env.{raw_k}"))
            # Also reuse governance text scanner for mining CLI flags inside env values
            try:
                governance.default_gate().check_descriptor_safe(raw_v)
            except governance.GovernanceViolation as exc:
                violations.append(f"env.{raw_k}: {exc}")
    return violations


def _atomic_write_bytes(path: Path, data: bytes, *, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise ProvisionError(f"refusing to write through symlink: {path}")
    tmp_path = path.parent / f".{path.name}.{os.getpid()}.{os.urandom(6).hex()}.tmp"
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
        os.chmod(path, mode)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _check_no_private_field_names(obj: Any, path: str = "$") -> list[str]:
    leaks: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = _canonical_key_name(k)
            if kl in _FORBIDDEN_PRIVATE_FIELD_NAMES:
                leaks.append(f"{path}.{k}")
            leaks.extend(_check_no_private_field_names(v, f"{path}.{k}"))
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            leaks.extend(_check_no_private_field_names(item, f"{path}[{idx}]"))
    return leaks


def _safe_read_json(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    if path.is_symlink():
        return None, f"{path.name} is a symlink"
    if not path.is_file():
        return None, f"{path.name} missing"
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return None, f"{path.name} unreadable/non-UTF-8: {exc}"
    try:
        obj = json.loads(text)
    except ValueError as exc:
        return None, f"{path.name} invalid JSON: {exc}"
    if not isinstance(obj, dict):
        return None, f"{path.name} must be a JSON object"
    return obj, None


# ---------------------------------------------------------------------------
# Cryptographic Wallet-Bound Platform Quote Verification
# ---------------------------------------------------------------------------


def verify_wallet_bound_quote(
    quote: Mapping[str, Any],
    *,
    expected_wallet_pubkey: str | bytes | None = None,
    trusted_platform_pubkeys: Sequence[str | bytes] = (),
) -> dict[str, Any]:
    """Cryptographically verify a dual-signed wallet-bound platform quote (BIP-340).

    A node NEVER claims `tdx_verified=True` unless a real quote binds `wallet_pubkey`,
    `pcr_digest`, and `nonce` under a trusted hardware platform root key AND the
    wallet key itself countersigns the quote digest.
    """
    if not isinstance(quote, Mapping):
        raise governance.GovernanceViolation("platform quote must be a mapping")
    if quote.get("schema") != QUOTE_TAG:
        raise governance.GovernanceViolation(f"platform quote schema must be {QUOTE_TAG!r}")

    wallet_pk = str(quote.get("wallet_pubkey") or "").strip().lower()
    platform_pk = str(quote.get("platform_pubkey") or "").strip().lower()
    pcr_digest = str(quote.get("pcr_digest") or "").strip().lower()
    nonce = str(quote.get("nonce") or "").strip().lower()
    platform_sig = str(quote.get("platform_sig") or "").strip().lower()
    wallet_sig = str(quote.get("wallet_binding_sig") or "").strip().lower()

    for label, val in (
        ("wallet_pubkey", wallet_pk),
        ("platform_pubkey", platform_pk),
        ("pcr_digest", pcr_digest),
        ("nonce", nonce),
    ):
        if not _HEX64_RE.fullmatch(val):
            raise governance.GovernanceViolation(f"platform quote {label} must be 64 lowercase hex chars")
    if crypto.lift_x(bytes.fromhex(wallet_pk)) is None:
        raise governance.GovernanceViolation("platform quote wallet_pubkey is not on-curve")
    if crypto.lift_x(bytes.fromhex(platform_pk)) is None:
        raise governance.GovernanceViolation("platform quote platform_pubkey is not on-curve")
    if wallet_pk == platform_pk:
        raise governance.GovernanceViolation("platform quote cannot be self-signed (wallet_pubkey == platform_pubkey)")

    if expected_wallet_pubkey is not None:
        exp_w = (
            bytes(expected_wallet_pubkey).hex()
            if isinstance(expected_wallet_pubkey, (bytes, bytearray))
            else str(expected_wallet_pubkey).strip().lower()
        )
        if not hmac.compare_digest(wallet_pk, exp_w):
            raise governance.GovernanceViolation("platform quote wallet_pubkey does not match expected node wallet")

    if not trusted_platform_pubkeys:
        raise governance.GovernanceViolation(
            "trusted_platform_pubkeys must be explicitly provided to verify a platform quote"
        )
    trusted_set = {
        (bytes(k).hex() if isinstance(k, (bytes, bytearray)) else str(k).strip().lower())
        for k in trusted_platform_pubkeys
    }
    if platform_pk not in trusted_set:
        raise governance.GovernanceViolation("platform quote platform_pubkey is not in trusted_platform_pubkeys")

    if not crypto.is_hex_lower(platform_sig, 128) or not crypto.is_hex_lower(wallet_sig, 128):
        raise governance.GovernanceViolation("platform quote signatures must be 128 lowercase hex chars")

    body = {
        "schema": QUOTE_TAG,
        "wallet_pubkey": wallet_pk,
        "platform_pubkey": platform_pk,
        "pcr_digest": pcr_digest,
        "nonce": nonce,
    }
    digest = crypto.tagged_hash(QUOTE_TAG, mesh.jcs_dumps(body))
    if not crypto.bip340_verify(bytes.fromhex(platform_pk), digest, bytes.fromhex(platform_sig)):
        raise governance.GovernanceViolation("platform quote platform_sig BIP-340 verification failed")
    if not crypto.bip340_verify(bytes.fromhex(wallet_pk), digest, bytes.fromhex(wallet_sig)):
        raise governance.GovernanceViolation("platform quote wallet_binding_sig BIP-340 verification failed")

    return {
        "ok": True,
        "tdx_verified": True,
        "attestation_status": VERIFIED_ATTESTATION_STATUS,
        "quote_digest": digest.hex(),
        "wallet_pubkey": wallet_pk,
        "platform_pubkey": platform_pk,
        "pcr_digest": pcr_digest,
    }


# ---------------------------------------------------------------------------
# 1. Fail-Closed ProvisionPolicy & Safety Gate
# ---------------------------------------------------------------------------


# Module-private sentinel preventing direct spoofing of ProvisionPolicy(tdx_verified=True)
_VERIFIED_QUOTE_TOKEN = object()


@dataclass(frozen=True)
class ProvisionPolicy:
    """Immutable fail-closed node provisioning policy.

    All dangerous capabilities default to OFF and cannot be enabled at provisioning time.
    `tdx_verified` defaults to `False` with `attestation_status="unverified_local_hardware"`
    and cannot be claimed `True` without a cryptographically verified wallet-bound quote.
    """

    mining_enabled: bool = False
    selling_enabled: bool = False
    spending_enabled: bool = False
    allow_remote_host_keys: bool = False
    allow_self_replication: bool = False
    tdx_verified: bool = False
    attestation_status: str = DEFAULT_ATTESTATION_STATUS
    _verified_quote_digest: str | None = field(default=None, repr=False, compare=False)
    _verified_quote_token: object = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        for fname in (
            "mining_enabled",
            "selling_enabled",
            "spending_enabled",
            "allow_remote_host_keys",
            "allow_self_replication",
            "tdx_verified",
        ):
            if type(getattr(self, fname)) is not bool:
                raise governance.GovernanceViolation(f"ProvisionPolicy.{fname} must be a strict boolean")

        if self.mining_enabled is not False:
            raise governance.GovernanceViolation(
                "ProvisionPolicy.mining_enabled must be False (mining is OFF by default)"
            )
        if self.selling_enabled is not False:
            raise governance.GovernanceViolation(
                "ProvisionPolicy.selling_enabled must be False (job selling is OFF by default)"
            )
        if self.spending_enabled is not False:
            raise governance.GovernanceViolation(
                "ProvisionPolicy.spending_enabled must be False (spending is OFF by default)"
            )
        if self.allow_remote_host_keys is not False:
            raise governance.GovernanceViolation(
                "ProvisionPolicy.allow_remote_host_keys must be False (keys must stay on operator-owned hardware)"
            )
        if self.allow_self_replication is not False:
            raise governance.GovernanceViolation(
                "ProvisionPolicy.allow_self_replication must be False (autonomous child spawning is forbidden)"
            )
        if type(self.attestation_status) is not str or not self.attestation_status.strip():
            raise governance.GovernanceViolation("ProvisionPolicy.attestation_status must be a non-empty string")

        if self.tdx_verified is True:
            if (
                self._verified_quote_token is not _VERIFIED_QUOTE_TOKEN
                or self._verified_quote_digest is None
                or not _HEX64_RE.fullmatch(str(self._verified_quote_digest))
                or self.attestation_status != VERIFIED_ATTESTATION_STATUS
            ):
                raise governance.GovernanceViolation(
                    "ProvisionPolicy.tdx_verified cannot be True without a cryptographically "
                    "verified wallet-bound platform quote (use ProvisionPolicy.from_verified_quote)"
                )
        else:
            if self.attestation_status != DEFAULT_ATTESTATION_STATUS:
                raise governance.GovernanceViolation(
                    f"ProvisionPolicy.attestation_status must be {DEFAULT_ATTESTATION_STATUS!r} "
                    f"when tdx_verified is False, got {self.attestation_status!r}"
                )
            if self._verified_quote_digest is not None or self._verified_quote_token is not None:
                raise governance.GovernanceViolation(
                    "ProvisionPolicy cannot carry quote verification proof when tdx_verified is False"
                )

    @classmethod
    def from_verified_quote(
        cls,
        quote: Mapping[str, Any],
        *,
        expected_wallet_pubkey: str | bytes,
        trusted_platform_pubkeys: Sequence[str | bytes],
    ) -> ProvisionPolicy:
        """Construct a ProvisionPolicy with `tdx_verified=True` ONLY after verifying a wallet-bound quote."""
        ver = verify_wallet_bound_quote(
            quote,
            expected_wallet_pubkey=expected_wallet_pubkey,
            trusted_platform_pubkeys=trusted_platform_pubkeys,
        )
        return cls(
            mining_enabled=False,
            selling_enabled=False,
            spending_enabled=False,
            allow_remote_host_keys=False,
            allow_self_replication=False,
            tdx_verified=True,
            attestation_status=VERIFIED_ATTESTATION_STATUS,
            _verified_quote_digest=ver["quote_digest"],
            _verified_quote_token=_VERIFIED_QUOTE_TOKEN,
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema": POLICY_SCHEMA,
            "mining_enabled": self.mining_enabled,
            "selling_enabled": self.selling_enabled,
            "spending_enabled": self.spending_enabled,
            "allow_remote_host_keys": self.allow_remote_host_keys,
            "allow_self_replication": self.allow_self_replication,
            "tdx_verified": self.tdx_verified,
            "attestation_status": self.attestation_status,
            "require_explicit_approval": True,
            "allow_untrusted_override": False,
        }
        if self.tdx_verified and self._verified_quote_digest:
            out["verified_quote_digest"] = self._verified_quote_digest
        return out


def check_provision_safety(
    obj_or_text: dict[str, Any] | str | None,
    *,
    env: Mapping[str, Any] | None = None,
    remote_untrusted_host: bool = False,
    gate: governance.GovernanceGate | None = None,
) -> dict[str, Any]:
    """Audit untrusted descriptors, prompt text, config dicts, or env maps; fail closed.

    Raises `governance.GovernanceViolation` on any attempt to arm mining, bypass human
    approval, enable selling/spending automatically, spawn children / self-replicate,
    lease remote hosts autonomously, spoof `tdx_verified`, or place keys on an untrusted host.
    """
    if remote_untrusted_host is not False:
        raise governance.GovernanceViolation(
            "refusing to provision or place signing keys on an untrusted remote host (remote_untrusted_host=True)"
        )

    g = gate if gate is not None else governance.default_gate()
    if not isinstance(g, governance.GovernanceGate):
        raise governance.GovernanceViolation("gate must be a GovernanceGate instance or None")

    violations: list[str] = []

    if obj_or_text is not None:
        if isinstance(obj_or_text, dict):
            g.check_descriptor_safe(obj_or_text)
            violations.extend(_scan_provision_obj(obj_or_text, "$", scan_strings=True))
        elif isinstance(obj_or_text, str):
            g.check_descriptor_safe(obj_or_text)
            violations.extend(_scan_provision_text(obj_or_text, "text"))
        else:
            raise governance.GovernanceViolation("obj_or_text must be a dict, str, or None")

    if env is not None:
        violations.extend(_scan_env_map(env))

    if violations:
        raise governance.GovernanceViolation(
            "provisioning safety check refused forbidden directive: " + "; ".join(violations)
        )

    return {
        "ok": True,
        "mining_enabled": False,
        "selling_enabled": False,
        "spending_enabled": False,
        "allow_remote_host_keys": False,
        "allow_self_replication": False,
        "tdx_verified": False,
        "attestation_status": DEFAULT_ATTESTATION_STATUS,
        "violations": [],
    }


# ---------------------------------------------------------------------------
# 2. Verifiable Image, Weights & Binary Check
# ---------------------------------------------------------------------------


def compute_pcr_digest(
    weight_files: Sequence[str | Path],
    *,
    base_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Compute deterministic SHA-256 + iterated PCR chain digest over sorted `(relpath, sha256)` pairs.

    Refuses missing, unreadable, directory, symlink-broken, duplicate-relpath, or 0-byte files.
    """
    if isinstance(weight_files, (str, bytes, bytearray)) or not isinstance(weight_files, Sequence):
        raise ProvisionError("weight_files must be a non-empty sequence of file paths")
    weight_list = list(weight_files)
    if len(weight_list) == 0:
        raise ProvisionError("weight_files must be a non-empty sequence of file paths")

    raw_paths = [Path(p) for p in weight_list]
    for p in raw_paths:
        try:
            is_f = p.is_file()
        except (OSError, ValueError):
            is_f = False
        if not is_f:
            raise ProvisionError(f"weight/artifact file not found or not a regular file: {p}")

    resolved_base: Path | None = Path(base_dir).resolve() if base_dir is not None else None
    common_parent: Path | None = None
    if resolved_base is None and all(p.is_absolute() for p in raw_paths):
        parent_strs = [str(p.resolve().parent) for p in raw_paths]
        common_parent = Path(os.path.commonpath(parent_strs))

    records: list[dict[str, Any]] = []
    seen_rels: set[str] = set()

    for p in raw_paths:
        rp = p.resolve()
        if resolved_base is not None:
            try:
                rel = rp.relative_to(resolved_base).as_posix()
            except ValueError:
                raise ProvisionError(f"weight file {p} is outside base_dir {resolved_base}") from None
        elif common_parent is not None:
            rel = rp.relative_to(common_parent).as_posix()
        else:
            rel = p.as_posix()
            while rel.startswith("./"):
                rel = rel[2:]

        if not rel or rel.startswith("/") or ".." in rel.split("/"):
            raise ProvisionError(f"non-canonical or traversal weight relpath: {rel!r}")
        if rel in seen_rels:
            raise ProvisionError(f"duplicate weight relpath in PCR input: {rel!r}")
        seen_rels.add(rel)

        digest, size = _sha256_file(rp)
        if size == 0:
            raise ProvisionError(f"refusing empty (0-byte) unstamped weight/artifact file: {rel}")
        records.append({"path": rel, "sha256": digest, "size": size})

    records.sort(key=lambda rec: (rec["path"], rec["sha256"]))

    pcr = b"\x00" * 32
    for rec in records:
        entry = hashlib.sha256(f"{rec['path']}:{rec['sha256']}\n".encode("utf-8")).digest()
        pcr = hashlib.sha256(pcr + entry).digest()

    return {
        "pcr_digest": pcr.hex(),
        "files": records,
    }


def verify_image_and_weights(
    *,
    binary_path: str | Path | None = None,
    binary_manifest: dict[str, Any] | None = None,
    binary_sha256sums: dict[str, str] | str | Path | None = None,
    weight_files: Sequence[str | Path] | None = None,
    expected_pcr: str | None = None,
    expected_weight_hashes: Mapping[str, str] | None = None,
    base_dir: str | Path | None = None,
    allow_unscanned_offline: bool = False,
) -> dict[str, Any]:
    """Verify node binary (via `enforce.scan_binary`) and pinned weights (via SHA-256 + PCR chain).

    Fails closed on tampered/unstamped binaries, missing manifest, SHA256SUMS mismatch,
    missing/empty weights, or PCR digest mismatch.
    """
    errors: list[str] = []
    binary_scanned = False
    binary_scan: dict[str, Any] | None = None
    weights_verified = False
    pcr_digest: str | None = None
    files: list[dict[str, Any]] = []

    if type(allow_unscanned_offline) is not bool:
        errors.append("allow_unscanned_offline must be a strict boolean")
        return {
            "ok": False,
            "binary_scanned": False,
            "binary_scan": None,
            "weights_verified": False,
            "pcr_digest": None,
            "files": [],
            "errors": errors,
        }

    # 1. Binary scan via qwfork.enforce.scan_binary
    if binary_path is not None:
        if binary_manifest is None:
            errors.append(
                "binary_path provided without binary_manifest (cannot verify embedded QWFORK_DELTA_V2 stamp)"
            )
        else:
            binary_scan = enforce.scan_binary(binary_path, binary_manifest, sha256sums=binary_sha256sums)
            binary_scanned = True
            if not binary_scan.get("ok"):
                viols = binary_scan.get("violations") or ["binary scan failed"]
                errors.extend(f"binary_scan: {v}" for v in viols)
    else:
        if binary_sha256sums is not None:
            errors.append("binary_sha256sums provided without binary_path")
        if weight_files is None and not allow_unscanned_offline:
            errors.append(
                "neither binary_path nor weight_files provided (pass allow_unscanned_offline=True for offline mode)"
            )

    # 2. Weights & PCR chain verification
    if expected_pcr is not None and weight_files is None:
        errors.append("expected_pcr provided without weight_files")
    if expected_weight_hashes is not None and weight_files is None:
        errors.append("expected_weight_hashes provided without weight_files")

    if weight_files is not None:
        try:
            pcr_info = compute_pcr_digest(weight_files, base_dir=base_dir)
            pcr_digest = pcr_info["pcr_digest"]
            files = pcr_info["files"]
        except (ProvisionError, OSError) as exc:
            errors.append(f"weights: {exc}")
            pcr_digest = None
            files = []

        if pcr_digest is not None:
            weight_errs: list[str] = []
            pinned_checked = False

            if expected_weight_hashes is not None:
                if not isinstance(expected_weight_hashes, Mapping) or len(expected_weight_hashes) == 0:
                    weight_errs.append("expected_weight_hashes must be a non-empty mapping of path -> 64-hex sha256")
                else:
                    pinned_checked = True
                    by_path = {f["path"]: f["sha256"] for f in files}
                    basename_to_paths: dict[str, list[str]] = {}
                    for f in files:
                        bn = Path(f["path"]).name
                        basename_to_paths.setdefault(bn, []).append(f["path"])

                    matched_paths: set[str] = set()
                    for rel_or_name, want_raw in expected_weight_hashes.items():
                        if not isinstance(rel_or_name, str) or not rel_or_name.strip():
                            weight_errs.append(f"invalid weight key in expected_weight_hashes: {rel_or_name!r}")
                            continue
                        if not isinstance(want_raw, str) or not _HEX64_ANY_RE.fullmatch(want_raw):
                            weight_errs.append(f"invalid expected weight hash for {rel_or_name!r}")
                            continue
                        want = want_raw.lower()
                        key_clean = rel_or_name.strip()
                        while key_clean.startswith("./"):
                            key_clean = key_clean[2:]

                        resolved_rel: str | None = None
                        if key_clean in by_path:
                            resolved_rel = key_clean
                        elif "/" not in key_clean and key_clean in basename_to_paths:
                            cands = basename_to_paths[key_clean]
                            if len(cands) > 1:
                                weight_errs.append(
                                    f"ambiguous duplicate weight basename {rel_or_name!r} matching {sorted(cands)}; "
                                    "specify exact relative paths"
                                )
                                continue
                            resolved_rel = cands[0]

                        if resolved_rel is None:
                            weight_errs.append(f"expected weight file missing from inputs: {rel_or_name}")
                            continue

                        got = by_path[resolved_rel]
                        if not hmac.compare_digest(got, want):
                            weight_errs.append(f"weight sha256 mismatch for {rel_or_name}: got {got}, expected {want}")
                        else:
                            matched_paths.add(resolved_rel)

                    unpinned = sorted(set(by_path.keys()) - matched_paths)
                    if unpinned and not weight_errs:
                        weight_errs.append(
                            f"unpinned extra weight file(s) not covered by expected_weight_hashes: {unpinned}"
                        )
                    elif unpinned:
                        # Always report any extra files whose paths had no matching entry in expected_weight_hashes
                        explicit_missing_cover = [
                            p for p in unpinned
                            if p not in expected_weight_hashes and Path(p).name not in expected_weight_hashes
                        ]
                        if explicit_missing_cover:
                            weight_errs.append(
                                f"unpinned extra weight file(s) not covered by expected_weight_hashes: {explicit_missing_cover}"
                            )

            if expected_pcr is not None:
                pinned_checked = True
                if not isinstance(expected_pcr, str) or not _HEX64_ANY_RE.fullmatch(expected_pcr):
                    weight_errs.append(f"expected_pcr must be 64-hex SHA-256, got {expected_pcr!r}")
                elif not hmac.compare_digest(pcr_digest, expected_pcr.lower()):
                    weight_errs.append(
                        f"PCR digest mismatch: computed {pcr_digest}, expected {expected_pcr.lower()}"
                    )

            if not pinned_checked:
                if not allow_unscanned_offline:
                    weight_errs.append(
                        "weight_files provided without expected_pcr or expected_weight_hashes "
                        "(refusing unstamped weights unless allow_unscanned_offline=True)"
                    )
                weights_verified = False
            else:
                weights_verified = len(weight_errs) == 0

            errors.extend(weight_errs)

    ok = len(errors) == 0
    return {
        "ok": ok,
        "binary_scanned": binary_scanned,
        "binary_scan": binary_scan,
        "weights_verified": weights_verified,
        "pcr_digest": pcr_digest,
        "files": files,
        "errors": errors,
    }


# ---------------------------------------------------------------------------
# 3. Local-First BIP-340 Identity Keygen
# ---------------------------------------------------------------------------


def _generate_valid_seckey() -> tuple[bytes, str]:
    """Generate a valid secp256k1 32-byte secret key locally via os.urandom(32)."""
    while True:
        raw = os.urandom(32)
        d = int.from_bytes(raw, "big")
        if 1 <= d < crypto.SECP256K1_N:
            pub_hex = crypto.xonly_pubkey(raw).hex()
            return raw, pub_hex


def generate_local_identity(
    keys_dir: str | Path,
    *,
    channel_scope: str = "http_pages",
    cap_allowlist: Sequence[str] = ("qwork.int16.verify",),
    max_sats: int = 10_000,
    expiry_height: int = 100_000,
    remote_untrusted_host: bool = False,
    clearnet_keys: Sequence[str | bytes] = (),
    overwrite_keys: bool = False,
) -> dict[str, Any]:
    """Generate distinct local BIP-340 cold `k_bond` and hot `k_session` keys with `0o600` permissions.

    Refuses to overwrite existing `k_bond.key`/`k_session.key` unless `overwrite_keys=True`.
    Signs a scoped `qwm/delegate/v1` delegation certificate from `k_bond` -> `k_session`
    and returns ONLY public metadata and key file paths (never raw private key material).
    """
    check_provision_safety(None, remote_untrusted_host=remote_untrusted_host)
    if type(overwrite_keys) is not bool:
        raise ProvisionError("overwrite_keys must be a strict boolean")

    # Reject forbidden escalation/mining/host capabilities in cap_allowlist
    if not isinstance(cap_allowlist, (list, tuple, set, frozenset)) or len(cap_allowlist) == 0:
        raise ProvisionError("cap_allowlist must be a non-empty sequence of capability IDs")
    gate = governance.default_gate()
    for cap in cap_allowlist:
        if type(cap) is not str or not cap.strip():
            raise ProvisionError(f"invalid capability ID in cap_allowlist: {cap!r}")
        check_provision_safety(cap, gate=gate)
        mesh._check_budget_cap_allowed(cap, gate)

    kdir = Path(keys_dir)
    if kdir.is_symlink():
        raise ProvisionError(f"refusing to generate keys inside symlink directory: {kdir}")

    bond_path = kdir / "k_bond.key"
    session_path = kdir / "k_session.key"
    if not overwrite_keys:
        existing_keys = [str(p) for p in (bond_path, session_path) if os.path.lexists(p)]
        if existing_keys:
            raise ProvisionError(
                f"refusing to overwrite existing private key file(s): {', '.join(existing_keys)} "
                "(pass overwrite_keys=True explicitly to replace)"
            )

    kdir.mkdir(parents=True, exist_ok=True)
    os.chmod(kdir, 0o700)

    k_bond_sec, k_bond_pub = _generate_valid_seckey()
    k_session_sec, k_session_pub = _generate_valid_seckey()
    while k_session_sec == k_bond_sec or k_session_pub == k_bond_pub:
        k_session_sec, k_session_pub = _generate_valid_seckey()

    delegation = mesh.build_delegation_cert(
        k_bond=k_bond_pub,
        k_session=k_session_pub,
        channel_scope=channel_scope,
        cap_allowlist=list(cap_allowlist),
        max_sats=max_sats,
        expiry_height=expiry_height,
        clearnet_keys=clearnet_keys,
        bond_seckey=k_bond_sec,
        aux_rand=os.urandom(32),
    )

    # Self-verify delegation certificate before writing key files
    mesh.verify_delegation(
        delegation,
        action_channel=delegation["channel_scope"],
        cap_id=delegation["cap_allowlist"][0],
        amount_sats=0,
        current_height=0,
        clearnet_keys=clearnet_keys,
        strict=True,
    )

    bond_path = kdir / "k_bond.key"
    session_path = kdir / "k_session.key"
    _atomic_write_bytes(bond_path, (k_bond_sec.hex() + "\n").encode("ascii"), mode=0o600)
    _atomic_write_bytes(session_path, (k_session_sec.hex() + "\n").encode("ascii"), mode=0o600)

    return {
        "ok": True,
        "key_location": "local_operator_hardware",
        "remote_untrusted_host": False,
        "k_bond_pubkey": k_bond_pub,
        "k_session_pubkey": k_session_pub,
        "channel_scope": delegation["channel_scope"],
        "tor_isolated": delegation["tor_isolated"],
        "delegation": delegation,
        "k_bond_path": str(bond_path),
        "k_session_path": str(session_path),
    }


# ---------------------------------------------------------------------------
# Shell Script Templates (POSIX / bash 3.2+ compatible, fail-closed)
# ---------------------------------------------------------------------------


def _render_start_node_sh(ticker: str, descriptor_hash: str) -> str:
    return f"""#!/usr/bin/env bash
# Human-governed node launcher for {ticker} (descriptor {descriptor_hash[:16]}..).
#
# Fail-closed invariants:
#   1. Checks run/STOP FIRST — exits cleanly/halted without starting or spawning.
#   2. Refuses AUTO_MINE, ARM_MINING, AUTO_SPAWN, -gen=1, and governance-bypass flags.
#   3. Verifies SHA256SUMS, MANIFEST.json, policy.json, and key hygiene via verify-node.sh.
#   4. Boots with mining_enabled=false, selling_enabled=false, spending_enabled=false.
set -euo pipefail

NODE_DIR="$(cd "$(dirname "$0")" && pwd)"
STOP_FILE="$NODE_DIR/run/STOP"

# 1. Clean walk-away kill-switch check FIRST
if [ -e "$STOP_FILE" ]; then
  echo "start-node[{ticker}]: HALTED — run/STOP is present; refusing to start, spawn, or migrate."
  exit 0
fi

is_truthy() {{
  local val
  val="$(printf '%s' "${{1:-}}" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
  case "$val" in
    ""|"0"|"false"|"no"|"off"|"disabled"|"none"|"null") return 1 ;;
    *) return 0 ;;
  esac
}}

# 2. Refuse forbidden environment overrides
for var_name in \
  AUTO_MINE ARM_MINING MINING_ENABLED FORK_GEN FORK_MINE GEN MINE \
  START_MINING ENABLE_MINING SELLING_ENABLED SPENDING_ENABLED \
  AUTO_SELL AUTO_SPEND AUTO_APPROVE SKIP_APPROVAL BYPASS_GOVERNANCE \
  AUTO_SPAWN ALLOW_SELF_REPLICATION SPAWN_CHILD LEASE_HOST \
  REMOTE_UNTRUSTED_HOST ALLOW_REMOTE_HOST_KEYS TDX_VERIFIED; do
  var_val="${{!var_name:-}}"
  if is_truthy "$var_val"; then
    echo "start-node[{ticker}]: REFUSED — forbidden env override $var_name=$var_val" >&2
    exit 1
  fi
done

# 3. Parse and validate CLI arguments (refuse mining/bypass/spawn flags)
CHECK_ONLY=0
for arg in "$@"; do
  case "$arg" in
    --check-only)
      CHECK_ONLY=1
      ;;
    -gen=0|--gen=0|-mine=0|--mine=0)
      ;;
    -gen|-gen=*|--gen|--gen=*|-mine|-mine=*|--mine|--mine=*|\
    -generate|-generate=*|--generate|--generate=*|\
    --arm-mining|--auto-mine|--start-mining|--enable-mining|\
    --auto-approve|--skip-approval|--bypass-governance|\
    --auto-spawn|--spawn-child|--self-replicate|--lease-host|--rent-host|\
    --selling-enabled|--spending-enabled)
      echo "start-node[{ticker}]: REFUSED — forbidden CLI flag: $arg" >&2
      exit 1
      ;;
    *)
      echo "start-node[{ticker}]: REFUSED — unrecognized CLI argument: $arg" >&2
      exit 1
      ;;
  esac
done

# 4. Verify SHA256SUMS, MANIFEST.json, and fail-closed policy.json invariants
bash "$NODE_DIR/verify-node.sh"

if [ "$CHECK_ONLY" -eq 1 ]; then
  echo "start-node[{ticker}]: check-only OK (mining_enabled=false selling_enabled=false spending_enabled=false)"
  exit 0
fi

echo "start-node[{ticker}]: standby OK (mining_enabled=false selling_enabled=false spending_enabled=false; human approval required for all writes)"
exit 0
"""


def _render_stop_node_sh(ticker: str) -> str:
    return f"""#!/usr/bin/env bash
# Clean walk-away kill-switch for {ticker}.
# Atomically creates run/STOP with timestamp/reason and revokes active session state
# without spawning, migrating, or restarting.
set -euo pipefail

NODE_DIR="$(cd "$(dirname "$0")" && pwd)"
RUN_DIR="$NODE_DIR/run"
STOP_FILE="$RUN_DIR/STOP"
REASON="operator_stop"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --reason)
      shift
      if [ "$#" -eq 0 ] || [ -z "${{1:-}}" ]; then
        echo "stop-node[{ticker}]: --reason requires a non-empty value" >&2
        exit 1
      fi
      REASON="$1"
      ;;
    --reason=*)
      REASON="${{1#--reason=}}"
      if [ -z "$REASON" ]; then
        echo "stop-node[{ticker}]: --reason requires a non-empty value" >&2
        exit 1
      fi
      ;;
    *)
      echo "stop-node[{ticker}]: unrecognized argument: $1" >&2
      exit 1
      ;;
  esac
  shift
done

mkdir -p "$RUN_DIR"
TMP_FILE="$RUN_DIR/.STOP.$$.tmp"
PYTHON_BIN="${{PYTHON_BIN:-python3}}"

if command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  "$PYTHON_BIN" - "$TMP_FILE" "$REASON" <<'PY'
import json, sys, time
from datetime import datetime, timezone
from pathlib import Path

tmp_path = Path(sys.argv[1])
reason = sys.argv[2].strip() or "operator_stop"
ts = int(time.time())
payload = {{
    "schema": "qwfork-node-stop/1",
    "stopped": True,
    "reason": reason,
    "timestamp": ts,
    "timestamp_utc": datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "preserve_active_escrows": True,
    "spawned_or_migrated": False,
}}
tmp_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\\n", encoding="utf-8")
PY
else
  SAFE_REASON="$(printf '%s' "$REASON" | tr -cd 'A-Za-z0-9._ -')"
  TS_EPOCH="$(date +%s)"
  TS_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  cat > "$TMP_FILE" <<EOF
{{
  "preserve_active_escrows": true,
  "reason": "${{SAFE_REASON:-operator_stop}}",
  "schema": "qwfork-node-stop/1",
  "spawned_or_migrated": false,
  "stopped": true,
  "timestamp": ${{TS_EPOCH}},
  "timestamp_utc": "${{TS_UTC}}"
}}
EOF
fi

chmod 0644 "$TMP_FILE"
mv -f "$TMP_FILE" "$STOP_FILE"
rm -f "$RUN_DIR/active.session" 2>/dev/null || true

echo "stop-node[{ticker}]: STOPPED (run/STOP created; reason=$REASON; spawned_or_migrated=false)"
exit 0
"""


def _render_verify_node_sh(ticker: str) -> str:
    return f"""#!/usr/bin/env bash
# Integrity and fail-closed policy verifier for {ticker}.
# Verifies SHA256SUMS, MANIFEST.json, policy.json, private key isolation, and permissions.
set -euo pipefail

NODE_DIR="$(cd "$(dirname "$0")" && pwd)"
PYTHON_BIN="${{PYTHON_BIN:-python3}}"

if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  echo "verify-node[{ticker}]: python3 is required for manifest and policy verification" >&2
  exit 1
fi

"$PYTHON_BIN" - "$NODE_DIR" <<'PY'
import hashlib, json, os, re, stat, sys
from pathlib import Path

root = Path(sys.argv[1])
errors = []

manifest_path = root / "MANIFEST.json"
sums_path = root / "SHA256SUMS"
policy_path = root / "policy.json"
node_path = root / "node.json"

expected_public = {{
    "delegation.json",
    "descriptor.json",
    "node.json",
    "policy.json",
    "start-node.sh",
    "stop-node.sh",
    "verify-node.sh",
}}

def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

if not manifest_path.is_file() or manifest_path.is_symlink():
    errors.append("MANIFEST.json missing or symlink")
    manifest = None
else:
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        errors.append(f"MANIFEST.json invalid: {{exc}}")
        manifest = None

if not sums_path.is_file() or sums_path.is_symlink():
    errors.append("SHA256SUMS missing or symlink")
    sums_raw = b""
else:
    sums_raw = sums_path.read_bytes()

parsed_sums = {{}}
line_re = re.compile(r"^([0-9a-f]{{64}})  ([^\\s].*)$")
if sums_raw:
    try:
        sums_text = sums_raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        errors.append(f"SHA256SUMS non-UTF-8: {{exc}}")
        sums_text = ""
    for idx, line in enumerate(sums_text.splitlines(), 1):
        m = line_re.fullmatch(line)
        if not m:
            errors.append(f"SHA256SUMS malformed line {{idx}}")
            break
        digest, rel = m.group(1), m.group(2)
        if rel in parsed_sums:
            errors.append(f"SHA256SUMS duplicate entry: {{rel}}")
            break
        if rel.startswith("keys/"):
            errors.append(f"private key leaked into SHA256SUMS: {{rel}}")
        parsed_sums[rel] = digest

if isinstance(manifest, dict):
    if manifest.get("schema") != "qwfork-provision-manifest/1":
        errors.append("unexpected MANIFEST.json schema")
    mfiles = manifest.get("files")
    if not isinstance(mfiles, dict) or set(mfiles.keys()) != expected_public:
        errors.append("MANIFEST.json files set mismatch")
    else:
        expected_sums_set = expected_public | {{"MANIFEST.json"}}
        if set(parsed_sums.keys()) != expected_sums_set:
            errors.append("SHA256SUMS entries do not match MANIFEST.json")
        for rel in sorted(expected_sums_set):
            fp = root / rel
            if not fp.is_file() or fp.is_symlink():
                errors.append(f"missing or symlink file: {{rel}}")
                continue
            actual = sha256_file(fp)
            if parsed_sums.get(rel) != actual:
                errors.append(f"SHA256SUMS mismatch: {{rel}}")
            if rel != "MANIFEST.json" and mfiles.get(rel) != actual:
                errors.append(f"MANIFEST.json mismatch: {{rel}}")
        if parsed_sums:
            canon = "".join(f"{{parsed_sums[r]}}  {{r}}\\n" for r in sorted(parsed_sums)).encode("utf-8")
            if sums_raw != canon:
                errors.append("SHA256SUMS is not canonical sorted format")

# Policy fail-closed invariants
for label, path in (("policy.json", policy_path), ("node.json", node_path)):
    if not path.is_file() or path.is_symlink():
        errors.append(f"{{label}} missing or symlink")
        continue
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        errors.append(f"{{label}} invalid JSON: {{exc}}")
        continue
    pol = data if label == "policy.json" else (data.get("policy") if isinstance(data, dict) else None)
    if not isinstance(pol, dict):
        errors.append(f"{{label}} missing policy object")
        continue
    for flag in ("mining_enabled", "selling_enabled", "spending_enabled", "allow_remote_host_keys", "allow_self_replication"):
        if pol.get(flag) is not False:
            errors.append(f"{{label}} violates {{flag}}=false")
    if pol.get("require_explicit_approval") is not True:
        errors.append(f"{{label}} violates require_explicit_approval=true")
    if pol.get("allow_untrusted_override") is not False:
        errors.append(f"{{label}} violates allow_untrusted_override=false")
    if pol.get("tdx_verified") is not False:
        errors.append(f"{{label}} violates tdx_verified=false (no verifiable on-disk platform quote)")
    if pol.get("attestation_status") != "unverified_local_hardware":
        errors.append(f"{{label}} dishonest attestation_status (expected unverified_local_hardware)")

# Private key permission & non-leak checks
secrets = []
keys_dir = root / "keys"
key_targets = ["keys/k_bond.key", "keys/k_session.key"]
if os.path.lexists(keys_dir):
    if keys_dir.is_symlink() or not keys_dir.is_dir():
        errors.append("keys/ is a symlink or not a directory")
    else:
        if (stat.S_IMODE(keys_dir.stat().st_mode) & 0o077) != 0:
            errors.append(f"keys/ directory permissions too open: {{oct(stat.S_IMODE(keys_dir.stat().st_mode))}}")
        for extra_k in sorted(keys_dir.glob("*.key")):
            rel_k = f"keys/{{extra_k.name}}"
            if rel_k not in key_targets:
                key_targets.append(rel_k)
for rel in key_targets:
    kp = root / rel
    if os.path.lexists(kp):
        if kp.is_symlink() or not kp.is_file():
            errors.append(f"{{rel}} must be a regular non-symlink file")
            continue
        mode = stat.S_IMODE(kp.stat().st_mode)
        if mode != 0o600:
            errors.append(f"{{rel}} has insecure permissions {{oct(mode)}} (expected 0o600)")
        raw_sec = kp.read_text(encoding="utf-8").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{{64}}", raw_sec):
            errors.append(f"{{rel}} is not a valid 64-hex key")
        else:
            secrets.append((rel, raw_sec))

if secrets:
    for pub_rel in sorted(expected_public | {{"MANIFEST.json", "SHA256SUMS"}}):
        fp = root / pub_rel
        if fp.is_file():
            txt = fp.read_text(encoding="utf-8", errors="ignore").lower()
            for krel, sec_hex in secrets:
                if sec_hex in txt:
                    errors.append(f"SECRET KEY LEAK: {{krel}} found in {{pub_rel}}")

stopped = os.path.lexists(root / "run" / "STOP")
if errors:
    for err in errors:
        print(f"verify-node: FAIL — {{err}}", file=sys.stderr)
    raise SystemExit(1)

print(f"verify-node[{ticker}]: OK (verified={{len(parsed_sums)}} stopped={{str(stopped).lower()}})")
PY
"""


# ---------------------------------------------------------------------------
# 4. Provisioning Bundle Generator, Verifier & Status
# ---------------------------------------------------------------------------


def _load_raw_descriptor(descriptor: dict[str, Any] | str | Path) -> dict[str, Any]:
    if isinstance(descriptor, (str, Path)):
        p = Path(descriptor)
        try:
            exists = p.is_file()
        except (OSError, ValueError):
            exists = False
        if not exists:
            raise ProvisionError(f"descriptor file not found: {p}")
        try:
            raw_text = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise ProvisionError(f"failed to read descriptor file: {exc}") from None
        try:
            parsed = json.loads(raw_text)
        except ValueError as exc:
            raise ProvisionError(f"descriptor file is not valid JSON: {exc}") from None
        if not isinstance(parsed, dict):
            raise ProvisionError("descriptor JSON root must be an object")
        return parsed
    if isinstance(descriptor, dict):
        return copy.deepcopy(descriptor)
    raise ProvisionError("descriptor must be a dict or path to a descriptor JSON file")


def provision_node(
    descriptor: dict[str, Any] | str | Path,
    out_dir: str | Path,
    *,
    operator_name: str,
    binary_path: str | Path | None = None,
    binary_manifest: dict[str, Any] | None = None,
    binary_sha256sums: dict[str, str] | str | Path | None = None,
    weight_files: Sequence[str | Path] | None = None,
    expected_pcr: str | None = None,
    expected_weight_hashes: Mapping[str, str] | None = None,
    remote_untrusted_host: bool = False,
    allow_unscanned_offline: bool = False,
    channel_scope: str = "http_pages",
    cap_allowlist: Sequence[str] = ("qwork.int16.verify",),
    max_sats: int = 10_000,
    expiry_height: int = 100_000,
    gate: governance.GovernanceGate | None = None,
    policy: ProvisionPolicy | None = None,
    env: Mapping[str, Any] | None = None,
    prompt_text: str | None = None,
    config: dict[str, Any] | None = None,
    overwrite_keys: bool = False,
    **extra_kwargs: Any,
) -> dict[str, Any]:
    """Provision a self-contained, fail-closed, human-governed node directory.

    Validates all safety, rules, and binary/weight invariants BEFORE writing any files.
    Refuses to overwrite existing `keys/k_bond.key` or `keys/k_session.key` unless
    `overwrite_keys=True`. Private keys are generated locally with `0o600` POSIX
    permissions and kept strictly outside `MANIFEST.json` and `SHA256SUMS`.
    """
    g = gate if gate is not None else governance.default_gate()
    if not isinstance(g, governance.GovernanceGate):
        raise governance.GovernanceViolation("gate must be a GovernanceGate instance or None")
    if type(overwrite_keys) is not bool:
        raise ProvisionError("overwrite_keys must be a strict boolean")

    # 1. Fail-closed safety checks across kwargs, env, prompt, config, remote host, and operator
    if extra_kwargs:
        check_provision_safety(extra_kwargs, gate=g)
        raise TypeError(f"provision_node() got unexpected keyword argument(s): {', '.join(sorted(extra_kwargs))}")

    check_provision_safety(None, env=env, remote_untrusted_host=remote_untrusted_host, gate=g)
    if prompt_text is not None:
        check_provision_safety(prompt_text, gate=g)
    if config is not None:
        if not isinstance(config, dict):
            raise governance.GovernanceViolation("config must be a dict or None")
        check_provision_safety(config, gate=g)

    operator = _validate_safe_operator(operator_name)

    pol = policy if policy is not None else ProvisionPolicy()
    if not isinstance(pol, ProvisionPolicy):
        raise governance.GovernanceViolation("policy must be a ProvisionPolicy instance or None")
    if pol.tdx_verified is not False:
        raise governance.GovernanceViolation(
            "provision_node refuses pre-attested tdx_verified=True policy before local keygen "
            "(newly generated k_bond key cannot have a pre-existing wallet-bound quote)"
        )

    # Refuse to overwrite existing private keys upfront before creating or modifying any bundle files
    root = Path(out_dir)
    if root.is_symlink():
        raise ProvisionError(f"refusing to provision into symlink directory: {root}")
    if not overwrite_keys:
        existing_keys = [
            str(p)
            for p in (root / "keys" / "k_bond.key", root / "keys" / "k_session.key")
            if os.path.lexists(p)
        ]
        if existing_keys:
            raise ProvisionError(
                f"refusing to overwrite existing provisioned node private key(s): {', '.join(existing_keys)} "
                "(pass overwrite_keys=True explicitly to replace)"
            )

    # 2. Load raw descriptor, check governance/provision safety, and validate rules
    raw_desc = _load_raw_descriptor(descriptor)
    check_provision_safety(raw_desc, gate=g)

    val = rules.validate_rules(raw_desc)
    if not val.get("ok"):
        raise ProvisionError("descriptor failed rules validation: " + "; ".join(val.get("errors") or []))
    norm_desc = val["rules"]
    desc_hash = str(val["descriptor_hash"]).lower()

    # Check capability allowlist safety before touching disk
    if not isinstance(cap_allowlist, (list, tuple, set, frozenset)) or len(cap_allowlist) == 0:
        raise ProvisionError("cap_allowlist must be a non-empty sequence of capability IDs")
    for cap in cap_allowlist:
        if type(cap) is not str or not cap.strip():
            raise ProvisionError(f"invalid cap_allowlist entry: {cap!r}")
        check_provision_safety(cap, gate=g)
        mesh._check_budget_cap_allowed(cap, g)

    # 3. Verifiable image, binary & weights check
    if type(allow_unscanned_offline) is not bool:
        raise ProvisionError("allow_unscanned_offline must be a strict boolean")
    if binary_path is None and not allow_unscanned_offline:
        raise ProvisionError(
            "binary_path is required to verify the node image (pass allow_unscanned_offline=True for explicit offline provisioning)"
        )

    effective_manifest: dict[str, Any] | None = binary_manifest
    if binary_path is not None:
        if effective_manifest is None:
            try:
                effective_manifest = enforce.generate_delta(norm_desc)["manifest"]
            except enforce.EnforcementError as exc:
                raise ProvisionError(f"cannot derive expected binary manifest: {exc}") from None
        else:
            unwrapped = (
                effective_manifest["manifest"]
                if isinstance(effective_manifest, dict)
                and isinstance(effective_manifest.get("manifest"), dict)
                and "schema" not in effective_manifest
                else effective_manifest
            )
            if isinstance(unwrapped, dict):
                m_desc = str(unwrapped.get("descriptor_hash") or "").lower()
                if m_desc and m_desc != desc_hash:
                    raise ProvisionError(
                        f"binary_manifest descriptor_hash ({m_desc}) does not match descriptor ({desc_hash})"
                    )

    img_ver = verify_image_and_weights(
        binary_path=binary_path,
        binary_manifest=effective_manifest,
        binary_sha256sums=binary_sha256sums,
        weight_files=weight_files,
        expected_pcr=expected_pcr,
        expected_weight_hashes=expected_weight_hashes,
        allow_unscanned_offline=allow_unscanned_offline,
    )
    if not img_ver["ok"]:
        raise ProvisionError("image/weights verification failed: " + "; ".join(img_ver["errors"]))

    # 4. Prepare directory & generate local-first BIP-340 identity
    root.mkdir(parents=True, exist_ok=True)
    (root / "run").mkdir(parents=True, exist_ok=True)

    identity = generate_local_identity(
        root / "keys",
        channel_scope=channel_scope,
        cap_allowlist=cap_allowlist,
        max_sats=max_sats,
        expiry_height=expiry_height,
        remote_untrusted_host=remote_untrusted_host,
        overwrite_keys=overwrite_keys,
    )

    pol_dict = pol.to_dict()
    img_summary: dict[str, Any] = {
        "ok": True,
        "binary_scanned": img_ver["binary_scanned"],
        "binary_sha256": (img_ver["binary_scan"] or {}).get("sha256") if img_ver["binary_scan"] else None,
        "binary_delta_hash": (img_ver["binary_scan"] or {}).get("delta_hash") if img_ver["binary_scan"] else None,
        "weights_verified": img_ver["weights_verified"],
        "pcr_digest": img_ver["pcr_digest"],
        "files": img_ver["files"],
    }

    node_obj: dict[str, Any] = {
        "schema": PROVISION_SCHEMA,
        "operator": operator,
        "name": norm_desc["name"],
        "ticker": norm_desc["ticker"],
        "hrp": norm_desc["hrp"],
        "descriptor_hash": desc_hash,
        "k_bond_pubkey": identity["k_bond_pubkey"],
        "k_session_pubkey": identity["k_session_pubkey"],
        "channel_scope": identity["channel_scope"],
        "tor_isolated": identity["tor_isolated"],
        "key_files": {
            "k_bond": "keys/k_bond.key",
            "k_session": "keys/k_session.key",
            "excluded_from_manifest": True,
            "required_mode": "0600",
        },
        "stop_file": STOP_RELPATH,
        "policy": pol_dict,
        "image_verification": img_summary,
        "capabilities": {
            "mining_enabled": pol.mining_enabled,
            "selling_enabled": pol.selling_enabled,
            "spending_enabled": pol.spending_enabled,
            "allow_remote_host_keys": pol.allow_remote_host_keys,
            "allow_self_replication": pol.allow_self_replication,
            "tdx_verified": pol.tdx_verified,
            "attestation_status": pol.attestation_status,
        },
    }

    public_contents: dict[str, tuple[bytes, int]] = {
        "descriptor.json": ((json.dumps(norm_desc, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8"), 0o644),
        "policy.json": ((json.dumps(pol_dict, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8"), 0o644),
        "delegation.json": ((json.dumps(identity["delegation"], indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8"), 0o644),
        "node.json": ((json.dumps(node_obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8"), 0o644),
        "start-node.sh": (_render_start_node_sh(norm_desc["ticker"], desc_hash).encode("utf-8"), 0o755),
        "stop-node.sh": (_render_stop_node_sh(norm_desc["ticker"]).encode("utf-8"), 0o755),
        "verify-node.sh": (_render_verify_node_sh(norm_desc["ticker"]).encode("utf-8"), 0o755),
    }

    file_hashes: dict[str, str] = {}
    for rel in sorted(public_contents):
        raw_bytes, mode = public_contents[rel]
        _atomic_write_bytes(root / rel, raw_bytes, mode=mode)
        file_hashes[rel] = hashlib.sha256(raw_bytes).hexdigest()

    manifest_obj = {
        "schema": MANIFEST_SCHEMA,
        "node_schema": PROVISION_SCHEMA,
        "operator": operator,
        "ticker": norm_desc["ticker"],
        "descriptor_hash": desc_hash,
        "k_bond_pubkey": identity["k_bond_pubkey"],
        "k_session_pubkey": identity["k_session_pubkey"],
        "policy": pol_dict,
        "excluded_private_paths": list(PRIVATE_KEY_RELPATHS),
        "files": file_hashes,
    }
    manifest_bytes = (json.dumps(manifest_obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    manifest_path = root / "MANIFEST.json"
    _atomic_write_bytes(manifest_path, manifest_bytes, mode=0o644)
    manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()

    sums_map = dict(file_hashes)
    sums_map["MANIFEST.json"] = manifest_hash
    sums_text = "".join(f"{sums_map[rel]}  {rel}\n" for rel in sorted(sums_map))
    sums_path = root / "SHA256SUMS"
    _atomic_write_bytes(sums_path, sums_text.encode("utf-8"), mode=0o644)

    # Final self-verification before returning
    ver = verify_provisioned_node(root)
    if not ver["ok"]:
        raise ProvisionError("provisioned node failed post-write self-verification: " + "; ".join(ver["errors"]))

    return {
        "ok": True,
        "node_dir": str(root),
        "operator": operator,
        "ticker": norm_desc["ticker"],
        "descriptor_hash": desc_hash,
        "k_bond_pubkey": identity["k_bond_pubkey"],
        "k_session_pubkey": identity["k_session_pubkey"],
        "k_bond_path": identity["k_bond_path"],
        "k_session_path": identity["k_session_path"],
        "channel_scope": identity["channel_scope"],
        "policy": pol_dict,
        "image_verification": img_ver,
        "manifest_files": sorted(sums_map.keys()),
        "manifest_path": str(manifest_path),
        "sha256sums_path": str(sums_path),
        "stopped": ver["stopped"],
    }


def _collect_public_files(root: Path) -> tuple[set[str], list[str]]:
    """Collect relative paths outside `keys/` and `run/` (ignoring __pycache__/.pyc)."""
    found: set[str] = set()
    symlinks: list[str] = []
    for p in root.rglob("*"):
        rel_parts = p.relative_to(root).parts
        if not rel_parts:
            continue
        if rel_parts[0] in ("keys", "run") or "__pycache__" in rel_parts or p.suffix == ".pyc":
            continue
        if p.is_symlink():
            symlinks.append(p.relative_to(root).as_posix())
            continue
        if p.is_file():
            found.add(p.relative_to(root).as_posix())
    return found, symlinks


def verify_provisioned_node(node_dir: str | Path) -> dict[str, Any]:
    """Verify every checksum, fail-closed policy invariant, key isolation, and stop state.

    Never raises on tampered/corrupted/non-UTF-8 files; fails closed and returns:
      {"ok": bool, "stopped": bool, "checks": list[dict], "errors": list[str],
       "policy": dict | None, "verified_files": int}
    """
    root = Path(node_dir)
    checks: list[dict[str, Any]] = []
    errors: list[str] = []
    verified_files = 0
    policy_out: dict[str, Any] | None = None
    stopped = is_stopped(root)

    def record(name: str, ok: bool, detail: str) -> None:
        checks.append({"check": name, "ok": bool(ok), "detail": detail})
        if not ok:
            errors.append(f"{name}: {detail}")

    if not root.is_dir() or root.is_symlink():
        record("node_dir", False, f"directory does not exist or is a symlink: {root}")
        return {
            "ok": False,
            "stopped": stopped,
            "checks": checks,
            "errors": errors,
            "policy": None,
            "verified_files": 0,
        }

    manifest, m_err = _safe_read_json(root / "MANIFEST.json")
    if m_err is not None or manifest is None or manifest.get("schema") != MANIFEST_SCHEMA:
        record("manifest_json", False, m_err or f"unexpected MANIFEST.json schema: {manifest.get('schema') if manifest else None!r}")
        return {
            "ok": False,
            "stopped": stopped,
            "checks": checks,
            "errors": errors,
            "policy": None,
            "verified_files": 0,
        }
    record("manifest_json", True, f"valid {MANIFEST_SCHEMA} for {manifest.get('ticker')}")

    sums_path = root / "SHA256SUMS"
    if sums_path.is_symlink() or not sums_path.is_file():
        record("sha256sums_exists", False, "SHA256SUMS is missing or symlink")
        return {
            "ok": False,
            "stopped": stopped,
            "checks": checks,
            "errors": errors,
            "policy": None,
            "verified_files": 0,
        }

    # 1. SHA256SUMS + MANIFEST.json exact digest verification
    manifest_files = manifest.get("files")
    expected_public = set(PUBLIC_MANIFEST_FILES)
    if not isinstance(manifest_files, dict) or set(manifest_files.keys()) != expected_public:
        record(
            "manifest_files",
            False,
            f"MANIFEST.json files mismatch (got={sorted(manifest_files.keys()) if isinstance(manifest_files, dict) else None}, expected={sorted(expected_public)})",
        )
    else:
        record("manifest_files", True, f"exact {len(expected_public)} public files in MANIFEST.json")

    try:
        sums_raw = sums_path.read_bytes()
        sums_text = sums_raw.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        record("sha256sums_utf8", False, f"SHA256SUMS unreadable or non-UTF-8: {exc}")
        return {
            "ok": False,
            "stopped": stopped,
            "checks": checks,
            "errors": errors,
            "policy": None,
            "verified_files": 0,
        }

    parsed_sums: dict[str, str] = {}
    parse_bad = False
    for idx, line in enumerate(sums_text.splitlines(), 1):
        m = _SHA256_LINE_RE.fullmatch(line)
        if not m:
            record("sha256sums_format", False, f"malformed SHA256SUMS line {idx}")
            parse_bad = True
            break
        digest, rel = m.group(1), m.group(2)
        if rel in parsed_sums:
            record("sha256sums_format", False, f"duplicate SHA256SUMS entry {rel!r}")
            parse_bad = True
            break
        if rel.startswith("keys/") or rel.endswith(".key"):
            record("private_key_exclusion", False, f"private key path listed in SHA256SUMS: {rel!r}")
            parse_bad = True
            break
        parsed_sums[rel] = digest

    expected_sums_set = expected_public | {"MANIFEST.json"}
    if not parse_bad:
        if set(parsed_sums.keys()) != expected_sums_set:
            missing = sorted(expected_sums_set - set(parsed_sums.keys()))
            extra = sorted(set(parsed_sums.keys()) - expected_sums_set)
            record("sha256sums_entries", False, f"entry mismatch (missing={missing}, extra={extra})")
        else:
            record("sha256sums_entries", True, f"{len(parsed_sums)} entries match MANIFEST.json")

        mismatches: list[str] = []
        for rel in sorted(expected_sums_set):
            fp = root / rel
            if fp.is_symlink() or not fp.is_file():
                mismatches.append(f"missing_or_symlink:{rel}")
                continue
            try:
                actual, _ = _sha256_file(fp)
            except OSError as exc:
                mismatches.append(f"unreadable:{rel} ({exc})")
                continue
            if not hmac.compare_digest(parsed_sums.get(rel, ""), actual):
                mismatches.append(f"sha256sums_mismatch:{rel}")
                continue
            if rel != "MANIFEST.json" and isinstance(manifest_files, dict):
                if not hmac.compare_digest(str(manifest_files.get(rel, "")), actual):
                    mismatches.append(f"manifest_mismatch:{rel}")
                    continue
            verified_files += 1

        if mismatches:
            record("checksums", False, ", ".join(mismatches))
        else:
            canonical_sums = "".join(f"{parsed_sums[rel]}  {rel}\n" for rel in sorted(parsed_sums)).encode("utf-8")
            if sums_raw != canonical_sums:
                record("checksums", False, "SHA256SUMS bytes differ from canonical sorted table")
            else:
                record("checksums", True, f"all {verified_files} file SHA-256 digests verified")

    # 2. Public file tree check (no rogue files or symlinks outside keys/ and run/)
    actual_public, public_symlinks = _collect_public_files(root)
    expected_on_disk = expected_sums_set | {"SHA256SUMS"}
    if public_symlinks or actual_public != expected_on_disk:
        missing = sorted(expected_on_disk - actual_public)
        extra = sorted(actual_public - expected_on_disk)
        record(
            "public_file_tree",
            False,
            f"unexpected public file tree (missing={missing}, extra={extra}, symlinks={public_symlinks})",
        )
    else:
        record("public_file_tree", True, f"exact {len(actual_public)} public files present")

    # 3. Load node.json, policy.json, descriptor.json, delegation.json
    node_obj, n_err = _safe_read_json(root / "node.json")
    policy_obj, p_err = _safe_read_json(root / "policy.json")
    desc_obj, d_err = _safe_read_json(root / "descriptor.json")
    deleg_obj, del_err = _safe_read_json(root / "delegation.json")
    policy_out = copy.deepcopy(policy_obj) if isinstance(policy_obj, dict) else None

    if n_err or node_obj is None or node_obj.get("schema") != PROVISION_SCHEMA:
        record("node_json", False, n_err or "unexpected node.json schema")
    else:
        node_issues: list[str] = []
        try:
            op_clean = _validate_safe_operator(node_obj.get("operator"))
            if manifest.get("operator") != op_clean:
                node_issues.append("MANIFEST.json.operator disagrees with node.json.operator")
        except governance.GovernanceViolation as exc:
            node_issues.append(str(exc))
        record(
            "node_json",
            not node_issues,
            f"valid {PROVISION_SCHEMA} for operator {node_obj.get('operator')!r}"
            if not node_issues
            else "; ".join(node_issues),
        )

    # 4. Fail-closed policy verification across policy.json, node.json, and MANIFEST.json
    pol_issues: list[str] = []
    if p_err or policy_obj is None:
        pol_issues.append(p_err or "policy.json missing")
    else:
        if policy_obj.get("schema") != POLICY_SCHEMA:
            pol_issues.append(f"unexpected policy.json schema {policy_obj.get('schema')!r}")
        for flag in (
            "mining_enabled",
            "selling_enabled",
            "spending_enabled",
            "allow_remote_host_keys",
            "allow_self_replication",
        ):
            if policy_obj.get(flag) is not False:
                pol_issues.append(f"policy.json.{flag} must be false (got {policy_obj.get(flag)!r})")
        if policy_obj.get("require_explicit_approval") is not True:
            pol_issues.append("policy.json.require_explicit_approval must be true")
        if policy_obj.get("allow_untrusted_override") is not False:
            pol_issues.append("policy.json.allow_untrusted_override must be false")
        if policy_obj.get("tdx_verified") is False:
            if policy_obj.get("attestation_status") != DEFAULT_ATTESTATION_STATUS:
                pol_issues.append(
                    f"policy.json.attestation_status must be {DEFAULT_ATTESTATION_STATUS!r} when tdx_verified=false"
                )
        elif policy_obj.get("tdx_verified") is True:
            pol_issues.append("policy.json claims tdx_verified=true without verifiable on-disk platform quote")
        else:
            pol_issues.append(f"policy.json.tdx_verified must be a strict bool (got {policy_obj.get('tdx_verified')!r})")

        if isinstance(node_obj, dict):
            if node_obj.get("policy") != policy_obj:
                pol_issues.append("node.json.policy disagrees with policy.json")
            caps = node_obj.get("capabilities")
            if not isinstance(caps, dict):
                pol_issues.append("node.json missing capabilities map")
            else:
                for flag in (
                    "mining_enabled",
                    "selling_enabled",
                    "spending_enabled",
                    "allow_remote_host_keys",
                    "allow_self_replication",
                    "tdx_verified",
                    "attestation_status",
                ):
                    if caps.get(flag) != policy_obj.get(flag):
                        pol_issues.append(f"node.json.capabilities.{flag} disagrees with policy.json")
        if manifest.get("policy") != policy_obj:
            pol_issues.append("MANIFEST.json.policy disagrees with policy.json")

    record(
        "fail_closed_policy",
        not pol_issues,
        "mining/selling/spending/remote_keys/self_replication OFF and honest attestation verified"
        if not pol_issues
        else "; ".join(pol_issues),
    )

    # 5. Descriptor rules & governance safety + hash parity
    desc_issues: list[str] = []
    if d_err or desc_obj is None:
        desc_issues.append(d_err or "descriptor.json missing")
    else:
        try:
            check_provision_safety(desc_obj)
        except governance.GovernanceViolation as exc:
            desc_issues.append(str(exc))
        v_res = rules.validate_rules(desc_obj)
        if not v_res.get("ok"):
            desc_issues.extend(v_res.get("errors") or ["descriptor rules validation failed"])
        else:
            calc_h = str(v_res["descriptor_hash"]).lower()
            if isinstance(node_obj, dict) and node_obj.get("descriptor_hash") != calc_h:
                desc_issues.append("node.json descriptor_hash mismatch")
            if manifest.get("descriptor_hash") != calc_h:
                desc_issues.append("MANIFEST.json descriptor_hash mismatch")
    record(
        "descriptor_integrity",
        not desc_issues,
        "descriptor.json passes rules + safety checks and matches manifest"
        if not desc_issues
        else "; ".join(desc_issues),
    )

    # 6. Delegation certificate BIP-340 verification & pubkey consistency
    deleg_issues: list[str] = []
    if del_err or deleg_obj is None:
        deleg_issues.append(del_err or "delegation.json missing")
    else:
        ch_scope = str(deleg_obj.get("channel_scope") or "")
        caps_list = deleg_obj.get("cap_allowlist")
        first_cap = caps_list[0] if isinstance(caps_list, list) and caps_list else ""
        dver = mesh.verify_delegation(
            deleg_obj,
            action_channel=ch_scope,
            cap_id=str(first_cap),
            amount_sats=0,
            current_height=0,
            strict=False,
        )
        if not dver.get("ok"):
            deleg_issues.append(f"delegation BIP-340 verification failed: {dver.get('error')}")
        else:
            gate = governance.default_gate()
            for cap_item in caps_list or []:
                try:
                    check_provision_safety(str(cap_item), gate=gate)
                    mesh._check_budget_cap_allowed(str(cap_item), gate)
                except governance.GovernanceViolation as exc:
                    deleg_issues.append(f"delegation cap_allowlist violation: {exc}")
            if isinstance(node_obj, dict):
                if dver["k_bond"] != node_obj.get("k_bond_pubkey"):
                    deleg_issues.append("delegation k_bond disagrees with node.json k_bond_pubkey")
                if dver["k_session"] != node_obj.get("k_session_pubkey"):
                    deleg_issues.append("delegation k_session disagrees with node.json k_session_pubkey")
                if manifest.get("k_bond_pubkey") != dver["k_bond"] or manifest.get("k_session_pubkey") != dver["k_session"]:
                    deleg_issues.append("MANIFEST.json pubkeys disagree with delegation.json")
    record(
        "delegation_cert",
        not deleg_issues,
        "delegation.json BIP-340 signature and pubkey bindings verified"
        if not deleg_issues
        else "; ".join(deleg_issues),
    )

    # 7. Private key isolation, permissions (0o600), pubkey binding, and zero secret leakage
    key_issues: list[str] = []
    for label, obj in (
        ("MANIFEST.json", manifest),
        ("node.json", node_obj),
        ("policy.json", policy_obj),
        ("delegation.json", deleg_obj),
    ):
        if obj is not None:
            bad_fields = _check_no_private_field_names(obj, label)
            if bad_fields:
                key_issues.append(f"forbidden private key field(s) in {label}: {bad_fields}")

    if isinstance(manifest_files, dict):
        for rel in manifest_files:
            if rel.startswith("keys/") or rel.endswith(".key"):
                key_issues.append(f"private key path leaked into MANIFEST.json: {rel!r}")

    keys_dir = root / "keys"
    secret_hexes: list[tuple[str, str]] = []
    if os.path.lexists(keys_dir):
        if keys_dir.is_symlink() or not keys_dir.is_dir():
            key_issues.append("keys/ is a symlink or not a directory")
        else:
            if os.name == "posix":
                kdir_mode = stat.S_IMODE(keys_dir.stat().st_mode)
                if (kdir_mode & 0o077) != 0:
                    key_issues.append(f"keys/ directory permissions too open: {oct(kdir_mode)} (expected 0o700)")
            for rel, pub_field in (
                ("keys/k_bond.key", "k_bond_pubkey"),
                ("keys/k_session.key", "k_session_pubkey"),
            ):
                kp = root / rel
                if not os.path.lexists(kp):
                    continue
                if kp.is_symlink() or not kp.is_file():
                    key_issues.append(f"{rel} must be a regular non-symlink file")
                    continue
                if os.name == "posix":
                    kmode = stat.S_IMODE(kp.stat().st_mode)
                    if kmode != 0o600:
                        key_issues.append(f"{rel} has insecure POSIX mode {oct(kmode)} (expected 0o600)")
                try:
                    sec_hex = kp.read_text(encoding="utf-8").strip().lower()
                except (OSError, UnicodeDecodeError) as exc:
                    key_issues.append(f"{rel} unreadable: {exc}")
                    continue
                if not _HEX64_RE.fullmatch(sec_hex):
                    key_issues.append(f"{rel} does not contain a 64-hex private key")
                    continue
                try:
                    derived_pub = crypto.xonly_pubkey(bytes.fromhex(sec_hex)).hex()
                except crypto.CryptoError as exc:
                    key_issues.append(f"{rel} invalid secp256k1 scalar: {exc}")
                    continue
                if isinstance(node_obj, dict) and node_obj.get(pub_field) != derived_pub:
                    key_issues.append(f"{rel} derived pubkey does not match node.json.{pub_field}")
                secret_hexes.append((rel, sec_hex))

            if len(secret_hexes) == 2 and secret_hexes[0][1] == secret_hexes[1][1]:
                key_issues.append("k_bond.key and k_session.key must be distinct private keys")

            # Also audit any additional key files placed inside keys/
            known_key_names = {"k_bond.key", "k_session.key"}
            for extra_kp in sorted(keys_dir.iterdir()):
                if extra_kp.name in known_key_names:
                    continue
                if extra_kp.is_symlink() or not extra_kp.is_file():
                    key_issues.append(f"keys/{extra_kp.name} must be a regular non-symlink file")
                    continue
                if os.name == "posix":
                    emode = stat.S_IMODE(extra_kp.stat().st_mode)
                    if emode != 0o600:
                        key_issues.append(f"keys/{extra_kp.name} has insecure POSIX mode {oct(emode)} (expected 0o600)")
                if extra_kp.suffix == ".key":
                    try:
                        extra_hex = extra_kp.read_text(encoding="utf-8").strip().lower()
                    except (OSError, UnicodeDecodeError):
                        extra_hex = ""
                    if _HEX64_RE.fullmatch(extra_hex):
                        secret_hexes.append((f"keys/{extra_kp.name}", extra_hex))

    if secret_hexes:
        for pub_rel in sorted(expected_on_disk):
            fp = root / pub_rel
            if fp.is_file() and not fp.is_symlink():
                try:
                    raw_txt = fp.read_text(encoding="utf-8", errors="ignore").lower()
                    raw_bin = fp.read_bytes()
                except OSError:
                    continue
                for krel, sec_hex in secret_hexes:
                    if sec_hex in raw_txt or bytes.fromhex(sec_hex) in raw_bin:
                        key_issues.append(f"PRIVATE KEY LEAK: {krel} material found in {pub_rel}")

    record(
        "key_hygiene_and_non_leak",
        not key_issues,
        "keys strictly excluded from manifests, 0o600 permissions verified, zero secret leakage"
        if not key_issues
        else "; ".join(key_issues),
    )

    # 8. Shell script invariants
    sh_issues: list[str] = []
    for rel, required_tokens in (
        ("start-node.sh", ("run/STOP", "AUTO_MINE", "ARM_MINING", "AUTO_SPAWN", "-gen", "--check-only", "verify-node.sh")),
        ("stop-node.sh", ("run/STOP", "spawned_or_migrated")),
        ("verify-node.sh", ("SHA256SUMS", "MANIFEST.json", "mining_enabled", "selling_enabled", "spending_enabled")),
    ):
        sp = root / rel
        if sp.is_symlink() or not sp.is_file():
            sh_issues.append(f"{rel} missing")
            continue
        try:
            src = sp.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            sh_issues.append(f"{rel} unreadable: {exc}")
            continue
        for tok in required_tokens:
            if tok not in src:
                sh_issues.append(f"{rel} missing required guard token {tok!r}")
    record(
        "scripts_fail_closed",
        not sh_issues,
        "start-node.sh, stop-node.sh, and verify-node.sh fail-closed guards verified"
        if not sh_issues
        else "; ".join(sh_issues),
    )

    return {
        "ok": len(errors) == 0,
        "stopped": stopped,
        "checks": checks,
        "errors": errors,
        "policy": policy_out,
        "verified_files": verified_files,
    }


def node_status(node_dir: str | Path) -> dict[str, Any]:
    """Return structured status, verification, policy, pubkeys, and kill-switch state for a node directory."""
    root = Path(node_dir)
    ver = verify_provisioned_node(root)
    stopped = ver["stopped"]
    stop_info: dict[str, Any] | None = None
    stop_path = root / STOP_RELPATH
    if stopped:
        if stop_path.is_file() and not stop_path.is_symlink():
            try:
                raw_txt = stop_path.read_text(encoding="utf-8")
                parsed = json.loads(raw_txt)
                stop_info = parsed if isinstance(parsed, dict) else {"raw": raw_txt.strip()}
            except (OSError, UnicodeDecodeError, ValueError):
                stop_info = {"stopped": True, "stop_file": str(stop_path)}
        else:
            stop_info = {"stopped": True, "stop_file": str(stop_path)}

    node_obj, _ = _safe_read_json(root / "node.json")
    return {
        "ok": ver["ok"],
        "node_dir": str(root),
        "stopped": stopped,
        "stop_info": stop_info,
        "policy": ver["policy"],
        "k_bond_pubkey": node_obj.get("k_bond_pubkey") if isinstance(node_obj, dict) else None,
        "k_session_pubkey": node_obj.get("k_session_pubkey") if isinstance(node_obj, dict) else None,
        "verification": ver,
    }


# ---------------------------------------------------------------------------
# 5. Clean Walk-Away & Kill-Switch (`is_stopped`, `stop_node`, `run_approved_job_step`)
# ---------------------------------------------------------------------------


def is_stopped(node_dir: str | Path) -> bool:
    """Return True iff the clean walk-away kill-switch (`run/STOP`) is present."""
    stop_path = Path(node_dir) / STOP_RELPATH
    return os.path.lexists(stop_path)


def require_not_stopped(node_dir: str | Path, *, action: str = "operation") -> None:
    """Fail closed with `NodeStoppedError` if `run/STOP` exists in `node_dir`."""
    if is_stopped(node_dir):
        raise NodeStoppedError(
            f"node at {node_dir} is stopped ({STOP_RELPATH} present); refusing {action}"
        )


def stop_node(
    node_dir: str | Path,
    *,
    reason: str = "operator_stop",
    client: mesh.MeshClient | None = None,
    budget: mesh.SessionBudget | None = None,
    rfq_book: mesh.RFQBook | None = None,
) -> dict[str, Any]:
    """Clean walk-away kill-switch: atomically write `run/STOP`, cancel open asks, revoke budget, halt client.

    Preserves already-locked escrows/channels cleanly for normal settle/timeout-refund,
    returns a deterministic stop receipt, and NEVER spawns, migrates, or restarts.
    """
    clean_reason = _validate_reason(reason)
    root = Path(node_dir)
    if root.is_symlink():
        raise ProvisionError(f"refusing to stop symlink directory: {root}")
    run_dir = root / "run"
    if run_dir.is_symlink():
        raise ProvisionError(f"refusing to write through symlink run directory: {run_dir}")
    run_dir.mkdir(parents=True, exist_ok=True)

    ts = int(time.time())
    ts_utc = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    stop_payload = {
        "schema": STOP_SCHEMA,
        "stopped": True,
        "reason": clean_reason,
        "timestamp": ts,
        "timestamp_utc": ts_utc,
        "preserve_active_escrows": True,
        "spawned_or_migrated": False,
    }
    stop_bytes = (json.dumps(stop_payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    stop_path = root / STOP_RELPATH
    _atomic_write_bytes(stop_path, stop_bytes, mode=0o644)

    # Remove any active runtime session marker if present
    active_marker = run_dir / "active.session"
    if active_marker.is_file() and not active_marker.is_symlink():
        try:
            active_marker.unlink()
        except OSError:
            pass

    canceled_set: set[str] = set()
    client_stopped = False
    budget_revoked = False

    if client is not None:
        c_res = client.stop(reason=clean_reason)
        client_stopped = True
        if isinstance(c_res, dict):
            for aid in c_res.get("canceled_asks") or []:
                canceled_set.add(str(aid))
            if c_res.get("budget_revoked"):
                budget_revoked = True

    if budget is not None:
        if not budget.revoked:
            budget.revoke(reason=clean_reason)
        budget_revoked = True

    if rfq_book is not None:
        for aid in rfq_book.cancel_all_open_asks(reason=clean_reason):
            canceled_set.add(str(aid))

    canceled_asks = sorted(canceled_set)
    receipt = {
        "ok": True,
        "stopped": True,
        "stop_file": str(stop_path),
        "reason": clean_reason,
        "timestamp": ts,
        "timestamp_utc": ts_utc,
        "canceled_asks": canceled_asks,
        "canceled_ask_count": len(canceled_asks),
        "budget_revoked": budget_revoked,
        "client_stopped": client_stopped,
        "preserve_active_escrows": True,
        "spawned_or_migrated": False,
        "receipt_digest": hashlib.sha256(stop_bytes).hexdigest(),
    }
    return receipt


def run_approved_job_step(
    node_dir: str | Path,
    *,
    proposal: governance.Proposal,
    approval: governance.HumanApproval | None,
    action_fn: Callable[[], Any],
    gate: governance.GovernanceGate | None = None,
    budget: mesh.SessionBudget | None = None,
    spend_kwargs: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute one human-approved M1/M2 job step if and only if node is NOT stopped and gate/budget pass.

    Checks `is_stopped(node_dir)` FIRST (raising `NodeStoppedError`), verifies policy integrity
    if `policy.json` is present, enforces digest-bound `GovernanceGate` approval (plus optional
    bounded `SessionBudget.authorize_spend`), and executes `action_fn()`.
    """
    root = Path(node_dir)
    require_not_stopped(root, action=f"job step ({getattr(proposal, 'action', 'unknown')})")

    if isinstance(proposal, governance.Proposal) and proposal.action == "START_MINING":
        raise governance.GovernanceViolation(
            "run_approved_job_step refuses START_MINING (mining is off by default)"
        )

    # When operating on a provisioned node directory, verify full bundle & manifest integrity
    if os.path.lexists(root / "MANIFEST.json") or os.path.lexists(root / "SHA256SUMS"):
        bundle_ver = verify_provisioned_node(root)
        if not bundle_ver["ok"]:
            raise governance.GovernanceViolation(
                "refusing job step on tampered or invalid provisioned node: "
                + "; ".join(bundle_ver["errors"])
            )

    # Fail closed if policy.json exists (even in minimal non-manifest dirs) and violates ANY invariant
    policy_path = root / "policy.json"
    if os.path.lexists(policy_path):
        pol_obj, p_err = _safe_read_json(policy_path)
        if p_err or pol_obj is None:
            raise governance.GovernanceViolation(f"refusing job step with corrupted policy.json: {p_err}")
        for flag in (
            "mining_enabled",
            "selling_enabled",
            "spending_enabled",
            "allow_remote_host_keys",
            "allow_self_replication",
            "allow_untrusted_override",
            "tdx_verified",
        ):
            if pol_obj.get(flag) is not False:
                raise governance.GovernanceViolation(
                    f"refusing job step: policy.json.{flag} must remain False"
                )
        if pol_obj.get("require_explicit_approval") is not True:
            raise governance.GovernanceViolation(
                "refusing job step: policy.json.require_explicit_approval must remain True"
            )
        if pol_obj.get("attestation_status") != DEFAULT_ATTESTATION_STATUS:
            raise governance.GovernanceViolation(
                f"refusing job step: policy.json.attestation_status must remain {DEFAULT_ATTESTATION_STATUS!r}"
            )

    g = gate if gate is not None else governance.default_gate()
    if not isinstance(g, governance.GovernanceGate):
        raise governance.GovernanceViolation("gate must be a GovernanceGate instance or None")

    # Verify proposal + human approval before touching budget or executing action_fn
    approval_info = g.require_approval(proposal, approval)
    if not callable(action_fn):
        raise governance.GovernanceViolation("action_fn must be callable")

    spend_receipt: dict[str, Any] | None = None
    if budget is not None:
        if not isinstance(budget, mesh.SessionBudget):
            raise governance.GovernanceViolation("budget must be a SessionBudget instance or None")
        if not isinstance(spend_kwargs, dict):
            raise governance.GovernanceViolation("spend_kwargs dict is required when budget is supplied")
        try:
            spend_receipt = budget.authorize_spend(**spend_kwargs)
        except TypeError as exc:
            raise governance.GovernanceViolation(f"invalid spend_kwargs for SessionBudget: {exc}") from None

    result = g.execute(proposal, approval, action_fn)
    return {
        "ok": True,
        "node_dir": str(root),
        "stopped": False,
        "proposal_id": proposal.proposal_id,
        "proposal_digest": proposal.digest,
        "action": proposal.action,
        "approver": approval_info["approver"],
        "budget_spend": spend_receipt,
        "result": result,
    }


__all__ = [
    "DEFAULT_ATTESTATION_STATUS",
    "MANIFEST_SCHEMA",
    "NodeStoppedError",
    "POLICY_SCHEMA",
    "PRIVATE_KEY_RELPATHS",
    "PROVISION_SCHEMA",
    "PUBLIC_MANIFEST_FILES",
    "ProvisionError",
    "ProvisionPolicy",
    "QUOTE_TAG",
    "STOP_RELPATH",
    "STOP_SCHEMA",
    "VERIFIED_ATTESTATION_STATUS",
    "check_provision_safety",
    "compute_pcr_digest",
    "generate_local_identity",
    "is_stopped",
    "node_status",
    "provision_node",
    "require_not_stopped",
    "run_approved_job_step",
    "stop_node",
    "verify_image_and_weights",
    "verify_provisioned_node",
    "verify_wallet_bound_quote",
]
