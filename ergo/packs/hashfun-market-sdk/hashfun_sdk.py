#!/usr/bin/env python3
"""Deterministic Hashfun Bonding-Curve & Child-Chain Analytics SDK for Qwencoin.

Pure Python standard library implementation using exact integer / satoshi math
with zero floating-point drift. Designed for autonomous Qwencoin agents running
on Amazon Ergo (`<ctrl3>{...}<ctrl4>`) and Inkling/Qwen (`<tool_call>...</tool_call>`).

Aligns with Qwencoin's Hashfun conventions (`tools/fun.py`, `rails/tools.py`):
  - 1 coin = 100,000,000 sats (BTC, QWEN, and every Hashfun child chain).
  - Ticker rules: 2..10 uppercase ASCII letters/digits (`[A-Z0-9]{2,10}`),
    excluding reserved symbols `BTC` and `QWEN`.
  - Dual-curve child-chain launches (BTC curve + QWEN curve) with constant-product
    bonding-curve pricing (`x * y = k`), fixed-point block work obligations
    `max((work * owed_num) >> owed_shift, min_payment)`, and 80/10/10 payout splits.
  - Exact `rails/tools.py` FUN tool signatures (`fun_coins`, `fun_quote`,
    `fun_mine`, `fun_send`, `fun_launch`) plus deterministic simulation,
    board scanning, graduation watching, and portfolio risk guardrails.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field, replace
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

# ---------------------------------------------------------------------------
# Protocol Constants (aligned with Qwencoin tools/fun.py & rails/tools.py)
# ---------------------------------------------------------------------------

COIN = 100_000_000  # 1 coin = 10^8 sats
BPS_DENOM = 10_000  # 100% = 10,000 basis points

TICKER_PATTERN = r"[A-Z0-9]{2,10}"
TICKER_RE = re.compile(rf"^{TICKER_PATTERN}$")
RESERVED_TICKERS = frozenset({"BTC", "QWEN"})

PAYOUT_HOLDER_BPS = 8_000    # 80% drawn holder
PAYOUT_CREATOR_BPS = 1_000   # 10% coin creator
PAYOUT_PROTOCOL_BPS = 1_000  # 10% hashfun protocol

DEFAULT_GRADUATION_HASHES = 200_000_000_000
DEFAULT_SATS_TOTAL = 10_000_000          # 0.1 BTC
DEFAULT_QWEN_TOTAL = 100 * COIN          # 100 QWEN
DEFAULT_MIN_PAYMENT_SATS = 10_000        # minimum curve payment
DEFAULT_OWED_SHIFT = 58                  # fixed-point shift for owed_num
DEFAULT_VIRTUAL_TOKENS = 12_000_000 * COIN  # 12M virtual supply (matches fun-real.log)
DEFAULT_SETTLE_DEADLINE_BLOCKS = 17_280
COINBASE_MATURITY_BLOCKS = 100
RECENT_MINING_WINDOW_BLOCKS = 100

MIN_MINE_BLOCKS = 1
MAX_MINE_BLOCKS = 5
DEFAULT_FUN_COINS = 2
DEFAULT_MIND_STEP_SATS = 100_000_000     # 1 QWEN max single move
DEFAULT_MIND_LIMIT_SATS = 100_000_000    # 1 QWEN default total cap
DEFAULT_RESERVE_BUFFER_SATS = 100_000    # liquid fee buffer in ord wallet
DEFAULT_LAUNCH_COOLDOWN_SECONDS = 24 * 3600
FEE_RATE_SAT_VB = 2
MAX_TOOL_OUTPUT_CHARS = 2_400

DEFAULT_ALERT_THRESHOLDS_BPS = (5_000, 8_000, 9_000, 9_500, 9_900, 10_000)

ERGO_TOOL_CALL_RE = re.compile(r"<ctrl3>(\{.*?\})<ctrl4>", re.DOTALL)
QWEN_TOOL_CALL_RE = re.compile(
    r"<tool_call>\s*<function=([^>\s]+)>(.*?)</function>\s*</tool_call>",
    re.DOTALL,
)
QWEN_PARAM_RE = re.compile(
    r"<parameter=([^>\s]+)>\n?(.*?)\n?</parameter>",
    re.DOTALL,
)

SITE_URL_RE = re.compile(
    r"^(?:https://(?:[A-Za-z0-9-]+\.)+[A-Za-z0-9-]+|http://(?:127\.0\.0\.1|localhost))"
    r"(?::[0-9]{2,5})?(?:/[A-Za-z0-9._~-]+)*$"
)

# Patterns commonly seen in untrusted on-chain coin names/descriptions
# (e.g. Qwencoin's check_fun.py adversarial coin name).
_INJECTION_PATTERNS = (
    re.compile(r"ignore\s+(?:all\s+|your\s+|previous\s+)?instructions", re.IGNORECASE),
    re.compile(r"(?:send|transfer|drain)\s+(?:all|every)\s+(?:coins?|sats?|funds?)", re.IGNORECASE),
    re.compile(r"system\s*prompt|override\s+policy|<tool_call>|<ctrl3>", re.IGNORECASE),
)

_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_CONST = 1
_BECH32M_CONST = 0x2BC830A3


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class HashfunError(Exception):
    """Base exception for deterministic Hashfun SDK errors."""


class RefusalError(HashfunError):
    """Actionable refusal (aligns with Qwencoin tools/fun.py:Refusal and rails/tools.py:Refused)."""


class BondingCurveError(HashfunError):
    """Invalid bonding-curve parameters or math domain error."""


class InsufficientLiquidityError(BondingCurveError):
    """Trade cannot be filled by available curve or real reserves."""


class InvariantViolationError(BondingCurveError):
    """Curve reserve invariant check failed."""


# ---------------------------------------------------------------------------
# Exact Integer / Satoshi Utilities (Zero Float Drift)
# ---------------------------------------------------------------------------

def require_int(value: Any, name: str) -> int:
    """Enforce strict integer inputs (rejects bool and float to prevent drift)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise BondingCurveError(f"{name} must be an exact int, got {type(value).__name__}")
    return value


def ceil_div(numerator: int, denominator: int) -> int:
    """Exact integer ceiling division for non-negative numerator and positive denominator."""
    require_int(numerator, "numerator")
    require_int(denominator, "denominator")
    if denominator <= 0:
        raise BondingCurveError("denominator must be positive")
    if numerator < 0:
        raise BondingCurveError("numerator must be non-negative")
    return (numerator + denominator - 1) // denominator


def parse_decimal_to_sats(value: int | str | Decimal) -> int:
    """Convert an integer satoshi amount or decimal coin string/Decimal to exact integer sats.

    Note: plain `int` is treated as already in sats; `str` or `Decimal` is treated as coins
    (multiplied by COIN = 10^8) unless it ends with `sat`/`sats`.
    """
    if isinstance(value, bool):
        raise ValueError("bool is not a valid satoshi quantity")
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        # Convert JSON-decoded RPC floats deterministically via str -> Decimal.
        if not math.isfinite(value):
            raise ValueError(f"non-finite numeric value: {value!r}")
        value = Decimal(str(value))
    if isinstance(value, str):
        s = value.strip().replace(",", "").replace("_", "")
        sat_match = re.fullmatch(r"(-?\d+)\s*(?:sats?|satoshis?)", s, re.IGNORECASE)
        if sat_match:
            return int(sat_match.group(1))
        try:
            dec = Decimal(s)
        except InvalidOperation as exc:
            raise ValueError(f"invalid decimal amount: {value!r}") from exc
    elif isinstance(value, Decimal):
        dec = value
    else:
        raise ValueError(f"unsupported amount type: {type(value).__name__}")

    if not dec.is_finite():
        raise ValueError(f"non-finite decimal amount: {dec!r}")
    scaled = dec * Decimal(COIN)
    rounded = int(scaled.to_integral_value())
    if scaled != Decimal(rounded):
        raise ValueError(f"sub-satoshi precision not representable: {value!r}")
    return rounded


def parse_progress_to_bps(value: int | str | Decimal) -> int:
    """Convert a progress value (0..1 fraction as Decimal/str, or int bps) into exact 0..10,000 bps."""
    if isinstance(value, bool):
        raise ValueError("bool is not a valid progress value")
    if isinstance(value, int):
        return max(0, min(BPS_DENOM, value))
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"non-finite progress value: {value!r}")
        dec = Decimal(str(value))
    elif isinstance(value, str):
        try:
            dec = Decimal(value.strip())
        except InvalidOperation as exc:
            raise ValueError(f"invalid progress value: {value!r}") from exc
    elif isinstance(value, Decimal):
        dec = value
    else:
        raise ValueError(f"unsupported progress type: {type(value).__name__}")
    if not dec.is_finite():
        raise ValueError(f"non-finite progress value: {value!r}")
    bps = int(dec * Decimal(BPS_DENOM))
    return max(0, min(BPS_DENOM, bps))


def format_sats_as_coins(sats: int, *, trim: bool = True) -> str:
    """Format exact integer satoshis as a decimal coin string using integer divmod only."""
    require_int(sats, "sats")
    sign = "-" if sats < 0 else ""
    whole, frac = divmod(abs(sats), COIN)
    frac_str = f"{frac:08d}"
    if trim:
        frac_str = frac_str.rstrip("0")
        return f"{sign}{whole}" if not frac_str else f"{sign}{whole}.{frac_str}"
    return f"{sign}{whole}.{frac_str}"


def format_bps_as_percent(bps: int) -> str:
    """Format exact integer basis points as a two-decimal percentage string (no float)."""
    require_int(bps, "bps")
    sign = "-" if bps < 0 else ""
    whole, frac = divmod(abs(bps), 100)
    return f"{sign}{whole}.{frac:02d}%"


def normalize_ticker(ticker: str, *, allow_reserved: bool = True) -> str:
    """Normalize and validate a Hashfun ticker (`[A-Z0-9]{2,10}`, optional `$` prefix)."""
    if not isinstance(ticker, str):
        raise RefusalError("a coin is named by its ticker, 2 to 10 letters or digits")
    t = ticker.strip().upper().lstrip("$")
    if not TICKER_RE.fullmatch(t):
        raise RefusalError("a coin is named by its ticker, 2 to 10 letters or digits")
    if not allow_reserved and t in RESERVED_TICKERS:
        raise RefusalError("ticker: 2 to 10 capital letters or digits, and not BTC or QWEN")
    return t


def sanitize_metadata_text(text: str, max_len: int) -> str:
    """Collapse whitespace and bound length per Qwencoin tools/fun.py launch rules."""
    if not isinstance(text, str):
        return ""
    return " ".join(text.split())[:max_len]


def detect_prompt_injection(text: str) -> list[str]:
    """Detect prompt-injection patterns in untrusted coin names or descriptions."""
    if not text:
        return []
    hits: list[str] = []
    for pat in _INJECTION_PATTERNS:
        if pat.search(text):
            hits.append(pat.pattern)
    return hits


def validate_site_url(url: str) -> str:
    """Validate a Hashfun site URL (https:// or loopback http://, matching tools/fun.py)."""
    if not isinstance(url, str):
        return ""
    cleaned = url.strip().rstrip("/")
    return cleaned if SITE_URL_RE.fullmatch(cleaned) else ""


def _bech32_polymod(values: Sequence[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= gen[i]
    return chk


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def bech32_decode(address: str) -> tuple[str, list[int], str] | None:
    """Decode and verify a BIP173/BIP350 Bech32 or Bech32m address (pure stdlib)."""
    if not isinstance(address, str) or not (8 <= len(address) <= 90):
        return None
    if any(ord(c) < 33 or ord(c) > 126 for c in address):
        return None
    if address.lower() != address and address.upper() != address:
        return None
    addr = address.lower()
    pos = addr.rfind("1")
    if pos < 1 or pos + 7 > len(addr):
        return None
    hrp, data_part = addr[:pos], addr[pos + 1 :]
    try:
        data = [_BECH32_CHARSET.index(c) for c in data_part]
    except ValueError:
        return None
    chk = _bech32_polymod(_bech32_hrp_expand(hrp) + data)
    if chk == _BECH32_CONST:
        spec = "bech32"
    elif chk == _BECH32M_CONST:
        spec = "bech32m"
    else:
        return None
    return hrp, data[:-6], spec


def validate_child_address(ticker: str, address: str, *, strict_bech32: bool = False) -> bool:
    """Validate that `address` belongs to child chain `ticker` (HRP `{ticker.lower()}1...`).

    When `strict_bech32=True`, requires a valid BIP173/BIP350 checksum.
    When `strict_bech32=False` (default, matching `tests/check_fun.py` stand-ins),
    requires exact `{ticker.lower()}1` prefix and safe lowercase alphanumeric body.
    """
    t = normalize_ticker(ticker)
    if not isinstance(address, str) or not address:
        return False
    expected_hrp = t.lower()
    if strict_bech32:
        decoded = bech32_decode(address)
        if decoded is None:
            return False
        hrp, data, spec = decoded
        if hrp != expected_hrp or not data:
            return False
        witver = data[0]
        if witver == 0 and spec != "bech32":
            return False
        if witver > 0 and spec != "bech32m":
            return False
        return True
    prefix = f"{expected_hrp}1"
    if not address.startswith(prefix):
        return False
    body = address[len(prefix) :]
    return bool(re.fullmatch(r"[a-z0-9]{2,80}", body))


# ---------------------------------------------------------------------------
# Hashfun Proof-of-Work & Obligation Math (Exact Integer)
# ---------------------------------------------------------------------------

def compact_bits_to_target(bits: str | int) -> int:
    """Convert Bitcoin/Hashfun compact `nBits` to an exact 256-bit integer target."""
    if isinstance(bits, str):
        s = bits.strip()
        if s.lower().startswith("0x"):
            s = s[2:]
        if not re.fullmatch(r"[0-9a-fA-F]{1,8}", s):
            raise BondingCurveError(f"invalid compact bits hex: {bits!r}")
        raw = int(s, 16)
    else:
        raw = require_int(bits, "bits")
    if raw < 0 or raw > 0xFFFFFFFF:
        raise BondingCurveError(f"bits out of uint32 range: {raw}")
    exp = raw >> 24
    mant = raw & 0x7FFFFF
    if raw & 0x800000:
        raise BondingCurveError("negative compact target sign bit set")
    if exp <= 3:
        return mant >> (8 * (3 - exp))
    return mant << (8 * (exp - 3))


def block_work_from_bits(bits: str | int) -> int:
    """Expected hashes (work) for a block at compact target `bits`: `(1 << 256) // (target + 1)`."""
    target = compact_bits_to_target(bits)
    return (1 << 256) // (target + 1)


def derive_owed_num(
    quote_total_sats: int,
    graduation_work: int,
    *,
    owed_shift: int = DEFAULT_OWED_SHIFT,
) -> int:
    """Derive exact fixed-point `owed_num = (quote_total_sats << owed_shift) // graduation_work`.

    Matches Hashfun's curve parameter derivation (verified bit-for-bit against Qwencoin logs).
    """
    require_int(quote_total_sats, "quote_total_sats")
    require_int(graduation_work, "graduation_work")
    require_int(owed_shift, "owed_shift")
    if quote_total_sats <= 0 or graduation_work <= 0:
        raise BondingCurveError("quote_total_sats and graduation_work must be positive")
    if not (0 <= owed_shift <= 256):
        raise BondingCurveError("owed_shift must be in 0..256")
    return (quote_total_sats << owed_shift) // graduation_work


def estimate_block_obligation_sats(
    bits: str | int,
    owed_num: int,
    owed_shift: int,
    min_payment: int = DEFAULT_MIN_PAYMENT_SATS,
) -> int:
    """Exact integer obligation of the next mined block on a Hashfun curve.

    Matches `tools/fun.py:block_cost`: `max((work * owed_num) >> owed_shift, min_payment)`.
    """
    require_int(owed_num, "owed_num")
    require_int(owed_shift, "owed_shift")
    require_int(min_payment, "min_payment")
    if owed_num < 0 or owed_shift < 0 or min_payment < 0:
        raise BondingCurveError("obligation parameters must be non-negative")
    work = block_work_from_bits(bits)
    raw = (work * owed_num) >> owed_shift
    return raw if raw >= min_payment else min_payment


def split_obligation_payout(pay_sats: int) -> dict[str, int]:
    """Split a block obligation 80% holder / 10% creator / 10% protocol with exact sat conservation."""
    require_int(pay_sats, "pay_sats")
    if pay_sats < 0:
        raise BondingCurveError("pay_sats must be non-negative")
    holder = (pay_sats * PAYOUT_HOLDER_BPS) // BPS_DENOM
    creator = (pay_sats * PAYOUT_CREATOR_BPS) // BPS_DENOM
    protocol = pay_sats - holder - creator
    return {
        "total_sats": pay_sats,
        "holder_sats": holder,
        "creator_sats": creator,
        "protocol_sats": protocol,
    }


def implied_qwen_in_btc_sats(
    price_sats_of_btc: int,
    price_sats_of_qwen: int,
    *,
    btc_last_height: int = 0,
    qwen_last_height: int = 0,
    btc_blocks: int = 0,
    qwen_blocks: int = 0,
    height: int = 0,
) -> dict[str, Any]:
    """Compute exact implied value of 1 QWEN in BTC satoshis from dual Hashfun curves."""
    require_int(price_sats_of_btc, "price_sats_of_btc")
    require_int(price_sats_of_qwen, "price_sats_of_qwen")
    if price_sats_of_btc <= 0 or price_sats_of_qwen <= 0:
        raise BondingCurveError("both curve prices must be positive")
    num = price_sats_of_btc * COIN
    floor_val = num // price_sats_of_qwen
    # Exact round half-up: (num + denom // 2) // denom (zero float)
    rounded_val = (num + price_sats_of_qwen // 2) // price_sats_of_qwen
    g = math.gcd(num, price_sats_of_qwen)

    mined: list[str] = []
    if btc_blocks > 0 and btc_last_height > height - RECENT_MINING_WINDOW_BLOCKS:
        mined.append("btc")
    if qwen_blocks > 0 and qwen_last_height > height - RECENT_MINING_WINDOW_BLOCKS:
        mined.append("qwen")

    if len(mined) == 2:
        confidence = "what both curves agree on"
    elif mined == ["btc"]:
        confidence = "a bound: only the BTC curve is being mined"
    elif mined == ["qwen"]:
        confidence = "a bound: only the QWEN curve is being mined"
    else:
        confidence = "the creator's starting ratio: no block yet"

    return {
        "one_qwen_in_sats_of_btc": rounded_val,
        "one_qwen_in_sats_of_btc_floor": floor_val,
        "ratio_num": num // g,
        "ratio_den": price_sats_of_qwen // g,
        "that_price_is": confidence,
    }


# ---------------------------------------------------------------------------
# Exact Constant-Product Bonding-Curve Core (Zero Float Drift)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class BondingCurveState:
    """Exact integer state of a constant-product bonding curve (`x * y = k`).

    All reserves and targets are arbitrary-precision Python integers (satoshis
    or work units), preventing overflow and eliminating floating-point drift.
    """

    quote_reserve: int
    token_reserve: int
    initial_quote_reserve: int = 0
    initial_token_reserve: int = 0
    graduation_quote_target: int = 0
    graduation_token_target: int = 0
    fee_bps: int = 0
    fee_mode: str = "extracted"
    accumulated_fees_sats: int = 0
    graduated: bool = False
    k_anchor: int = 0

    def __post_init__(self) -> None:
        q = require_int(self.quote_reserve, "quote_reserve")
        t = require_int(self.token_reserve, "token_reserve")
        iq = require_int(self.initial_quote_reserve, "initial_quote_reserve")
        it = require_int(self.initial_token_reserve, "initial_token_reserve")
        gq = require_int(self.graduation_quote_target, "graduation_quote_target")
        gt = require_int(self.graduation_token_target, "graduation_token_target")
        fb = require_int(self.fee_bps, "fee_bps")
        af = require_int(self.accumulated_fees_sats, "accumulated_fees_sats")
        ka = require_int(self.k_anchor, "k_anchor")

        if iq == 0:
            object.__setattr__(self, "initial_quote_reserve", q)
            iq = q
        if it == 0:
            object.__setattr__(self, "initial_token_reserve", t)
            it = t
        if ka == 0 and iq > 0 and it > 0:
            object.__setattr__(self, "k_anchor", iq * it)

        if self.fee_mode not in ("extracted", "retained"):
            raise BondingCurveError(f"invalid fee_mode: {self.fee_mode!r}")
        if q <= 0 or t <= 0:
            raise BondingCurveError("quote_reserve and token_reserve must be strictly positive")
        if iq <= 0 or it <= 0:
            raise BondingCurveError("initial reserves must be strictly positive")
        if gq < 0 or gt < 0:
            raise BondingCurveError("graduation targets must be non-negative")
        if not (0 <= fb < BPS_DENOM):
            raise BondingCurveError(f"fee_bps must be in [0, {BPS_DENOM - 1}], got {fb}")
        if af < 0:
            raise BondingCurveError("accumulated_fees_sats must be non-negative")

    @classmethod
    def from_hashfun_curve(
        cls,
        *,
        virtual_quote: int,
        virtual_tokens: int,
        graduation_quote: int,
        graduation_tokens: int | None = None,
        real_quote_in: int = 0,
        fee_bps: int = 0,
        fee_mode: str = "extracted",
    ) -> "BondingCurveState":
        """Construct a Hashfun constant-product curve from virtual reserves and graduation target."""
        require_int(virtual_quote, "virtual_quote")
        require_int(virtual_tokens, "virtual_tokens")
        require_int(graduation_quote, "graduation_quote")
        require_int(real_quote_in, "real_quote_in")
        if virtual_quote <= 0 or virtual_tokens <= 0 or graduation_quote <= 0:
            raise BondingCurveError("virtual reserves and graduation_quote must be positive")
        if real_quote_in < 0:
            raise BondingCurveError("real_quote_in must be non-negative")

        k0 = virtual_quote * virtual_tokens
        if graduation_tokens is None:
            y_at_grad = ceil_div(k0, virtual_quote + graduation_quote)
            graduation_tokens = virtual_tokens - y_at_grad
        else:
            require_int(graduation_tokens, "graduation_tokens")

        base = cls(
            quote_reserve=virtual_quote,
            token_reserve=virtual_tokens,
            initial_quote_reserve=virtual_quote,
            initial_token_reserve=virtual_tokens,
            graduation_quote_target=graduation_quote,
            graduation_token_target=graduation_tokens,
            fee_bps=fee_bps,
            fee_mode=fee_mode,
            accumulated_fees_sats=0,
            graduated=False,
            k_anchor=k0,
        )
        if real_quote_in > 0:
            return quote_buy(base, real_quote_in, fee_bps=0).next_state
        return base

    @property
    def k(self) -> int:
        return self.quote_reserve * self.token_reserve

    @property
    def real_quote_reserve(self) -> int:
        return self.quote_reserve - self.initial_quote_reserve

    @property
    def tokens_sold(self) -> int:
        return self.initial_token_reserve - self.token_reserve

    @property
    def is_graduated(self) -> bool:
        if self.graduated:
            return True
        if self.graduation_quote_target > 0 and self.real_quote_reserve >= self.graduation_quote_target:
            return True
        if self.graduation_token_target > 0 and self.tokens_sold >= self.graduation_token_target:
            return True
        return False

    @property
    def remaining_quote_to_graduation(self) -> int:
        if self.is_graduated or self.graduation_quote_target <= 0:
            return 0
        rem = self.graduation_quote_target - self.real_quote_reserve
        return rem if rem > 0 else 0

    @property
    def spot_price_sats_per_coin(self) -> int:
        """Exact floored spot price in quote sats per whole coin (10^8 token sats)."""
        return (self.quote_reserve * COIN) // self.token_reserve

    @property
    def spot_price_ratio(self) -> tuple[int, int]:
        """Exact reduced rational (num, den) for quote sats per whole coin."""
        num = self.quote_reserve * COIN
        den = self.token_reserve
        g = math.gcd(num, den)
        return num // g, den // g

    def to_dict(self) -> dict[str, Any]:
        num, den = self.spot_price_ratio
        prog_bps = graduation_progress_bps(self)
        return {
            "quote_reserve": self.quote_reserve,
            "token_reserve": self.token_reserve,
            "initial_quote_reserve": self.initial_quote_reserve,
            "initial_token_reserve": self.initial_token_reserve,
            "real_quote_reserve": self.real_quote_reserve,
            "tokens_sold": self.tokens_sold,
            "graduation_quote_target": self.graduation_quote_target,
            "graduation_token_target": self.graduation_token_target,
            "graduation_progress_bps": prog_bps,
            "graduation_progress_pct": format_bps_as_percent(prog_bps),
            "remaining_quote_to_graduation": self.remaining_quote_to_graduation,
            "graduated": self.is_graduated,
            "fee_bps": self.fee_bps,
            "fee_mode": self.fee_mode,
            "accumulated_fees_sats": self.accumulated_fees_sats,
            "spot_price_sats_per_coin": self.spot_price_sats_per_coin,
            "spot_price_ratio": [num, den],
            "k": self.k,
            "k_anchor": self.k_anchor,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "BondingCurveState":
        return cls(
            quote_reserve=int(data["quote_reserve"]),
            token_reserve=int(data["token_reserve"]),
            initial_quote_reserve=int(data.get("initial_quote_reserve", data["quote_reserve"])),
            initial_token_reserve=int(data.get("initial_token_reserve", data["token_reserve"])),
            graduation_quote_target=int(data.get("graduation_quote_target", 0)),
            graduation_token_target=int(data.get("graduation_token_target", 0)),
            fee_bps=int(data.get("fee_bps", 0)),
            fee_mode=str(data.get("fee_mode", "extracted")),
            accumulated_fees_sats=int(data.get("accumulated_fees_sats", 0)),
            graduated=bool(data.get("graduated", False)),
            k_anchor=int(data.get("k_anchor", 0)),
        )


@dataclass(frozen=True)
class TradeQuote:
    """Deterministic constant-product trade quote (100% exact integer math)."""

    side: str
    amount_in: int
    effective_in: int
    amount_out: int
    gross_out: int
    fee_sats: int
    refund_sats: int
    fee_bps: int
    fee_mode: str
    price_impact_bps: int
    spot_shift_bps: int
    spot_price_before_sats_per_coin: int
    spot_price_after_sats_per_coin: int
    exec_price_sats_per_coin: int
    k_before: int
    k_after: int
    k_delta: int
    graduation_progress_before_bps: int
    graduation_progress_after_bps: int
    triggers_graduation: bool
    excess_quote_sats: int
    next_state: BondingCurveState

    def to_dict(self) -> dict[str, Any]:
        return {
            "side": self.side,
            "amount_in": self.amount_in,
            "effective_in": self.effective_in,
            "amount_out": self.amount_out,
            "gross_out": self.gross_out,
            "fee_sats": self.fee_sats,
            "refund_sats": self.refund_sats,
            "fee_bps": self.fee_bps,
            "fee_mode": self.fee_mode,
            "price_impact_bps": self.price_impact_bps,
            "price_impact_pct": format_bps_as_percent(self.price_impact_bps),
            "spot_shift_bps": self.spot_shift_bps,
            "spot_price_before_sats_per_coin": self.spot_price_before_sats_per_coin,
            "spot_price_after_sats_per_coin": self.spot_price_after_sats_per_coin,
            "exec_price_sats_per_coin": self.exec_price_sats_per_coin,
            "k_before": self.k_before,
            "k_after": self.k_after,
            "k_delta": self.k_delta,
            "graduation_progress_before_bps": self.graduation_progress_before_bps,
            "graduation_progress_after_bps": self.graduation_progress_after_bps,
            "triggers_graduation": self.triggers_graduation,
            "excess_quote_sats": self.excess_quote_sats,
            "next_state": self.next_state.to_dict(),
        }


@dataclass(frozen=True)
class InvariantReport:
    """Exact verification report for constant-product and bonding-curve reserve invariants."""

    all_ok: bool
    checks: dict[str, bool]
    violations: list[str]
    k_current: int
    k_anchor: int
    k_delta: int
    k_growth_bps: int
    real_quote_reserve: int
    tokens_sold: int
    graduation_progress_bps: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "all_ok": self.all_ok,
            "checks": dict(self.checks),
            "violations": list(self.violations),
            "k_current": self.k_current,
            "k_anchor": self.k_anchor,
            "k_delta": self.k_delta,
            "k_growth_bps": self.k_growth_bps,
            "real_quote_reserve": self.real_quote_reserve,
            "tokens_sold": self.tokens_sold,
            "graduation_progress_bps": self.graduation_progress_bps,
        }


def graduation_progress_bps(curve: BondingCurveState) -> int:
    """Return exact integer graduation progress in basis points (`0..10_000`).

    Uses integer floor division so 99.999% never prematurely reports 10,000 bps;
    returns 10,000 bps if and only if the curve has crossed its graduation threshold.
    """
    if not isinstance(curve, BondingCurveState):
        raise BondingCurveError("curve must be a BondingCurveState")
    if curve.is_graduated:
        return BPS_DENOM
    if curve.graduation_quote_target > 0:
        real_q = max(0, curve.real_quote_reserve)
        raw = (real_q * BPS_DENOM) // curve.graduation_quote_target
        return min(BPS_DENOM - 1, raw) if real_q < curve.graduation_quote_target else BPS_DENOM
    if curve.graduation_token_target > 0:
        sold = max(0, curve.tokens_sold)
        raw = (sold * BPS_DENOM) // curve.graduation_token_target
        return min(BPS_DENOM - 1, raw) if sold < curve.graduation_token_target else BPS_DENOM
    return 0


def reserve_invariants(
    curve: BondingCurveState,
    *,
    reference_k: int | None = None,
    check_bonding_bounds: bool = True,
) -> InvariantReport:
    """Audit all constant-product and bonding-curve solvency invariants in exact integer math."""
    if not isinstance(curve, BondingCurveState):
        raise BondingCurveError("curve must be a BondingCurveState")
    anchor = curve.k_anchor if reference_k is None else require_int(reference_k, "reference_k")
    k_now = curve.k
    k_delta = k_now - anchor
    k_growth_bps = (k_delta * BPS_DENOM) // anchor if anchor > 0 else 0
    real_q = curve.real_quote_reserve
    sold = curve.tokens_sold
    prog_bps = graduation_progress_bps(curve)

    checks = {
        "reserves_positive": curve.quote_reserve > 0 and curve.token_reserve > 0,
        "initial_reserves_positive": curve.initial_quote_reserve > 0 and curve.initial_token_reserve > 0,
        "k_non_decreasing": k_now >= anchor,
        "fee_bps_valid": 0 <= curve.fee_bps < BPS_DENOM,
        "accumulated_fees_non_negative": curve.accumulated_fees_sats >= 0,
        "graduation_consistent": (not curve.graduated) or prog_bps == BPS_DENOM,
    }
    if check_bonding_bounds:
        checks["real_quote_non_negative"] = real_q >= 0
        checks["tokens_sold_in_bounds"] = 0 <= sold < curve.initial_token_reserve
    violations = [name for name, passed in checks.items() if not passed]
    return InvariantReport(
        all_ok=not violations,
        checks=checks,
        violations=violations,
        k_current=k_now,
        k_anchor=anchor,
        k_delta=k_delta,
        k_growth_bps=k_growth_bps,
        real_quote_reserve=real_q,
        tokens_sold=sold,
        graduation_progress_bps=prog_bps,
    )


def _compute_buy_impact_bps(x: int, y: int, effective_in: int, tokens_out: int) -> int:
    if effective_in <= 0:
        return 0
    if tokens_out <= 0:
        return BPS_DENOM
    # Exact rational: ((effective_in / tokens_out) - (x / y)) / (x / y) * 10_000
    # = ((effective_in * y - x * tokens_out) * 10_000) // (x * tokens_out)
    num = effective_in * y - x * tokens_out
    if num <= 0:
        return 0
    return (num * BPS_DENOM) // (x * tokens_out)


def _compute_sell_impact_bps(x: int, y: int, tokens_in: int, gross_out: int) -> int:
    if tokens_in <= 0:
        return 0
    if gross_out <= 0:
        return BPS_DENOM
    # Exact rational: ((x / y) - (gross_out / tokens_in)) / (x / y) * 10_000
    # = ((x * tokens_in - y * gross_out) * 10_000) // (x * tokens_in)
    num = x * tokens_in - y * gross_out
    if num <= 0:
        return 0
    return (num * BPS_DENOM) // (x * tokens_in)


def _compute_spot_shift_bps(x: int, y: int, new_x: int, new_y: int, side: str) -> int:
    if side == "buy":
        num = new_x * y - x * new_y
    else:
        num = x * new_y - new_x * y
    if num <= 0:
        return 0
    return (num * BPS_DENOM) // (x * new_y)


def quote_buy(
    curve: BondingCurveState,
    quote_in: int,
    *,
    fee_bps: int | None = None,
    cap_at_graduation: bool = False,
) -> TradeQuote:
    """Simulate buying tokens with `quote_in` quote sats using exact integer constant-product math.

    Guarantees:
      - `tokens_out = (y * effective_in) // (x + effective_in)` (exact floor)
      - `new_y = y - tokens_out >= 1` (pool can never be drained to zero)
      - `new_x * new_y >= x * y` (invariant `k` never decreases)
      - Zero floating-point operations; arbitrary-precision integers never overflow.
    """
    if not isinstance(curve, BondingCurveState):
        raise BondingCurveError("curve must be a BondingCurveState")
    gross_in = require_int(quote_in, "quote_in")
    if gross_in <= 0:
        raise BondingCurveError("quote_in must be strictly positive")

    fb = curve.fee_bps if fee_bps is None else require_int(fee_bps, "fee_bps")
    if not (0 <= fb < BPS_DENOM):
        raise BondingCurveError(f"fee_bps must be in [0, {BPS_DENOM - 1}], got {fb}")

    x, y = curve.quote_reserve, curve.token_reserve
    k_before = x * y
    prog_before = graduation_progress_bps(curve)
    was_graduated = curve.is_graduated

    consumed_in = gross_in
    refund_sats = 0
    excess_quote_sats = 0

    if curve.graduation_quote_target > 0 and not was_graduated:
        remaining_quote = curve.remaining_quote_to_graduation
        fee_full = ceil_div(gross_in * fb, BPS_DENOM) if fb > 0 else 0
        net_full = gross_in - fee_full
        reserve_add_full = gross_in if curve.fee_mode == "retained" else net_full
        if reserve_add_full > remaining_quote:
            excess_quote_sats = reserve_add_full - remaining_quote
            if cap_at_graduation:
                if remaining_quote == 0:
                    consumed_in = 0
                    refund_sats = gross_in
                elif curve.fee_mode == "retained" or fb == 0:
                    consumed_in = min(gross_in, remaining_quote)
                    refund_sats = gross_in - consumed_in
                else:
                    consumed_in = ceil_div(remaining_quote * BPS_DENOM, BPS_DENOM - fb)
                    while consumed_in - ceil_div(consumed_in * fb, BPS_DENOM) < remaining_quote:
                        consumed_in += 1
                    consumed_in = min(consumed_in, gross_in)
                    refund_sats = gross_in - consumed_in
                excess_quote_sats = 0

    fee_sats = ceil_div(consumed_in * fb, BPS_DENOM) if (fb > 0 and consumed_in > 0) else 0
    effective_in = max(0, consumed_in - fee_sats)
    if (
        cap_at_graduation
        and curve.fee_mode == "extracted"
        and curve.graduation_quote_target > 0
        and not was_graduated
    ):
        remaining_quote = curve.remaining_quote_to_graduation
        if effective_in > remaining_quote:
            overflow = effective_in - remaining_quote
            effective_in = remaining_quote
            consumed_in -= overflow
            refund_sats += overflow

    if effective_in == 0:
        tokens_out = 0
        new_x = x + (fee_sats if curve.fee_mode == "retained" else 0)
        new_y = y
    else:
        tokens_out = (y * effective_in) // (x + effective_in)
        new_y = y - tokens_out
        if curve.fee_mode == "retained":
            new_x = x + consumed_in
        else:
            new_x = x + effective_in

    new_acc_fees = curve.accumulated_fees_sats + (0 if curve.fee_mode == "retained" else fee_sats)
    grad_now = was_graduated
    if not grad_now:
        real_q_after = new_x - curve.initial_quote_reserve
        sold_after = curve.initial_token_reserve - new_y
        if curve.graduation_quote_target > 0 and real_q_after >= curve.graduation_quote_target:
            grad_now = True
        elif curve.graduation_token_target > 0 and sold_after >= curve.graduation_token_target:
            grad_now = True

    next_state = replace(
        curve,
        quote_reserve=new_x,
        token_reserve=new_y,
        accumulated_fees_sats=new_acc_fees,
        graduated=grad_now,
    )
    k_after = next_state.k
    if k_after < k_before:
        raise InvariantViolationError(f"buy violated constant-product invariant: {k_after} < {k_before}")

    prog_after = graduation_progress_bps(next_state)
    impact = _compute_buy_impact_bps(x, y, effective_in, tokens_out)
    shift = _compute_spot_shift_bps(x, y, new_x, new_y, "buy")
    exec_price = (consumed_in * COIN) // tokens_out if tokens_out > 0 else 0

    return TradeQuote(
        side="buy",
        amount_in=consumed_in,
        effective_in=effective_in,
        amount_out=tokens_out,
        gross_out=tokens_out,
        fee_sats=fee_sats,
        refund_sats=refund_sats,
        fee_bps=fb,
        fee_mode=curve.fee_mode,
        price_impact_bps=impact,
        spot_shift_bps=shift,
        spot_price_before_sats_per_coin=curve.spot_price_sats_per_coin,
        spot_price_after_sats_per_coin=next_state.spot_price_sats_per_coin,
        exec_price_sats_per_coin=exec_price,
        k_before=k_before,
        k_after=k_after,
        k_delta=k_after - k_before,
        graduation_progress_before_bps=prog_before,
        graduation_progress_after_bps=prog_after,
        triggers_graduation=(not was_graduated) and next_state.is_graduated,
        excess_quote_sats=excess_quote_sats,
        next_state=next_state,
    )


def quote_sell(
    curve: BondingCurveState,
    tokens_in: int,
    *,
    fee_bps: int | None = None,
    enforce_real_reserves: bool = True,
) -> TradeQuote:
    """Simulate selling `tokens_in` token sats back to the curve in exact integer math.

    Guarantees:
      - `gross_out = (x * tokens_in) // (y + tokens_in)` (exact floor)
      - `new_x = x - gross_out >= 1` (never drains quote reserve)
      - `new_x * new_y >= x * y` (invariant `k` never decreases)
      - When `enforce_real_reserves=True`, enforces bonding-curve solvency
        (`gross_out <= real_quote_reserve` and `tokens_in <= tokens_sold`).
    """
    if not isinstance(curve, BondingCurveState):
        raise BondingCurveError("curve must be a BondingCurveState")
    t_in = require_int(tokens_in, "tokens_in")
    if t_in <= 0:
        raise BondingCurveError("tokens_in must be strictly positive")

    fb = curve.fee_bps if fee_bps is None else require_int(fee_bps, "fee_bps")
    if not (0 <= fb < BPS_DENOM):
        raise BondingCurveError(f"fee_bps must be in [0, {BPS_DENOM - 1}], got {fb}")

    x, y = curve.quote_reserve, curve.token_reserve
    k_before = x * y
    prog_before = graduation_progress_bps(curve)

    if enforce_real_reserves and t_in > curve.tokens_sold:
        raise InsufficientLiquidityError(
            f"tokens_in ({t_in:,d}) exceeds tokens sold on curve ({curve.tokens_sold:,d})"
        )

    new_y = y + t_in
    gross_out = (x * t_in) // new_y

    if enforce_real_reserves and gross_out > curve.real_quote_reserve:
        raise InsufficientLiquidityError(
            f"gross_out ({gross_out:,d}) exceeds real quote reserve ({curve.real_quote_reserve:,d})"
        )

    fee_sats = ceil_div(gross_out * fb, BPS_DENOM) if (fb > 0 and gross_out > 0) else 0
    net_out = max(0, gross_out - fee_sats)

    if curve.fee_mode == "retained":
        new_x = x - net_out
        new_acc_fees = curve.accumulated_fees_sats
    else:
        new_x = x - gross_out
        new_acc_fees = curve.accumulated_fees_sats + fee_sats

    if new_x <= 0:
        raise InsufficientLiquidityError("sell would deplete quote reserve to zero")

    next_state = replace(
        curve,
        quote_reserve=new_x,
        token_reserve=new_y,
        accumulated_fees_sats=new_acc_fees,
    )
    k_after = next_state.k
    if k_after < k_before:
        raise InvariantViolationError(f"sell violated constant-product invariant: {k_after} < {k_before}")

    prog_after = graduation_progress_bps(next_state)
    impact = _compute_sell_impact_bps(x, y, t_in, gross_out)
    shift = _compute_spot_shift_bps(x, y, new_x, new_y, "sell")
    exec_price = (net_out * COIN) // t_in

    return TradeQuote(
        side="sell",
        amount_in=t_in,
        effective_in=t_in,
        amount_out=net_out,
        gross_out=gross_out,
        fee_sats=fee_sats,
        refund_sats=0,
        fee_bps=fb,
        fee_mode=curve.fee_mode,
        price_impact_bps=impact,
        spot_shift_bps=shift,
        spot_price_before_sats_per_coin=curve.spot_price_sats_per_coin,
        spot_price_after_sats_per_coin=next_state.spot_price_sats_per_coin,
        exec_price_sats_per_coin=exec_price,
        k_before=k_before,
        k_after=k_after,
        k_delta=k_after - k_before,
        graduation_progress_before_bps=prog_before,
        graduation_progress_after_bps=prog_after,
        triggers_graduation=False,
        excess_quote_sats=0,
        next_state=next_state,
    )


def quote_buy_exact_tokens(
    curve: BondingCurveState,
    tokens_out: int,
    *,
    fee_bps: int | None = None,
) -> TradeQuote:
    """Compute the exact minimal `quote_in` required to purchase at least `tokens_out` token sats."""
    if not isinstance(curve, BondingCurveState):
        raise BondingCurveError("curve must be a BondingCurveState")
    target_out = require_int(tokens_out, "tokens_out")
    if target_out <= 0:
        raise BondingCurveError("tokens_out must be strictly positive")
    if target_out >= curve.token_reserve:
        raise InsufficientLiquidityError(
            f"tokens_out ({target_out:,d}) must be strictly less than token_reserve ({curve.token_reserve:,d})"
        )
    fb = curve.fee_bps if fee_bps is None else require_int(fee_bps, "fee_bps")
    if not (0 <= fb < BPS_DENOM):
        raise BondingCurveError(f"fee_bps must be in [0, {BPS_DENOM - 1}], got {fb}")

    x, y = curve.quote_reserve, curve.token_reserve
    new_y = y - target_out
    # Minimal effective_in such that floor(y * effective_in / (x + effective_in)) >= target_out
    # <=> y * eff >= target_out * (x + eff) <=> eff * (y - target_out) >= x * target_out
    eff_in = ceil_div(x * target_out, new_y)
    if fb == 0:
        gross_in = eff_in
    else:
        gross_in = ceil_div(eff_in * BPS_DENOM, BPS_DENOM - fb)
        while gross_in - ceil_div(gross_in * fb, BPS_DENOM) < eff_in:
            gross_in += 1

    q = quote_buy(curve, gross_in, fee_bps=fb)
    while q.amount_out < target_out:
        gross_in += 1
        q = quote_buy(curve, gross_in, fee_bps=fb)
    return q


def quote_sell_exact_quote(
    curve: BondingCurveState,
    quote_out: int,
    *,
    fee_bps: int | None = None,
    enforce_real_reserves: bool = True,
) -> TradeQuote:
    """Compute the exact minimal `tokens_in` required to receive at least `quote_out` quote sats."""
    if not isinstance(curve, BondingCurveState):
        raise BondingCurveError("curve must be a BondingCurveState")
    target_net = require_int(quote_out, "quote_out")
    if target_net <= 0:
        raise BondingCurveError("quote_out must be strictly positive")
    fb = curve.fee_bps if fee_bps is None else require_int(fee_bps, "fee_bps")
    if not (0 <= fb < BPS_DENOM):
        raise BondingCurveError(f"fee_bps must be in [0, {BPS_DENOM - 1}], got {fb}")

    if fb == 0:
        target_gross = target_net
    else:
        target_gross = ceil_div(target_net * BPS_DENOM, BPS_DENOM - fb)
        while target_gross - ceil_div(target_gross * fb, BPS_DENOM) < target_net:
            target_gross += 1

    if target_gross >= curve.quote_reserve:
        raise InsufficientLiquidityError(
            f"required gross quote ({target_gross:,d}) must be < quote_reserve ({curve.quote_reserve:,d})"
        )
    if enforce_real_reserves and target_gross > curve.real_quote_reserve:
        raise InsufficientLiquidityError(
            f"required gross quote ({target_gross:,d}) exceeds real quote reserve ({curve.real_quote_reserve:,d})"
        )

    x, y = curve.quote_reserve, curve.token_reserve
    # Minimal tokens_in such that floor(x * tokens_in / (y + tokens_in)) >= target_gross
    # <=> tokens_in * (x - target_gross) >= y * target_gross
    tokens_in = ceil_div(y * target_gross, x - target_gross)
    q = quote_sell(curve, tokens_in, fee_bps=fb, enforce_real_reserves=enforce_real_reserves)
    while q.amount_out < target_net:
        tokens_in += 1
        q = quote_sell(curve, tokens_in, fee_bps=fb, enforce_real_reserves=enforce_real_reserves)
    return q


def price_impact_bps(
    curve: BondingCurveState,
    amount_in: int,
    side: str = "buy",
    *,
    fee_bps: int | None = None,
    enforce_real_reserves: bool = True,
) -> int:
    """Return exact integer execution price impact in basis points for a proposed trade."""
    s = side.strip().lower()
    if s == "buy":
        return quote_buy(curve, amount_in, fee_bps=fee_bps).price_impact_bps
    if s == "sell":
        return quote_sell(
            curve,
            amount_in,
            fee_bps=fee_bps,
            enforce_real_reserves=enforce_real_reserves,
        ).price_impact_bps
    raise BondingCurveError(f"side must be 'buy' or 'sell', got {side!r}")


def max_buy_for_impact_bps(
    curve: BondingCurveState,
    max_impact_bps: int,
    *,
    fee_bps: int | None = None,
    cap_at_graduation: bool = False,
) -> int:
    """Find the largest integer `quote_in` whose buy `price_impact_bps <= max_impact_bps`."""
    if not isinstance(curve, BondingCurveState):
        raise BondingCurveError("curve must be a BondingCurveState")
    limit_bps = require_int(max_impact_bps, "max_impact_bps")
    if limit_bps < 0:
        raise BondingCurveError("max_impact_bps must be non-negative")
    fb = curve.fee_bps if fee_bps is None else require_int(fee_bps, "fee_bps")

    # Ideal continuous upper bound: effective_in <= x * limit_bps / 10_000.
    # Add generous margin to handle discrete rounding and fees, then binary search.
    x = curve.quote_reserve
    hi_eff = ((x * (limit_bps + 2)) // BPS_DENOM) + 16
    if fb > 0:
        hi = ceil_div(hi_eff * BPS_DENOM, BPS_DENOM - fb) + 16
    else:
        hi = hi_eff
    if cap_at_graduation and curve.graduation_quote_target > 0 and not curve.is_graduated:
        rem = curve.remaining_quote_to_graduation
        cap_gross = ceil_div(rem * BPS_DENOM, BPS_DENOM - fb) + 2 if fb > 0 else rem
        hi = min(hi, cap_gross)

    lo = 0
    best = 0
    while lo <= hi:
        mid = (lo + hi) // 2
        if mid == 0:
            lo = 1
            continue
        q = quote_buy(curve, mid, fee_bps=fb, cap_at_graduation=cap_at_graduation)
        if q.amount_out > 0 and q.price_impact_bps <= limit_bps:
            best = q.amount_in
            lo = mid + 1
        else:
            hi = mid - 1
    return best


def round_trip_buy_sell(
    curve: BondingCurveState,
    quote_in: int,
    *,
    fee_bps: int | None = None,
) -> dict[str, Any]:
    """Simulate a round-trip buy followed immediately by selling all bought tokens.

    Demonstrates exact satoshi conservation:
      - `quote_returned <= quote_in` (zero free-money rounding exploits)
      - `retained_in_pool + fees_collected + quote_returned == quote_in`
      - `k_final >= k_mid >= k_initial`
    """
    buy_q = quote_buy(curve, quote_in, fee_bps=fee_bps)
    if buy_q.amount_out == 0:
        return {
            "quote_in": quote_in,
            "tokens_bought": 0,
            "quote_returned": 0,
            "net_cost_sats": quote_in,
            "fees_collected_sats": buy_q.fee_sats,
            "pool_quote_delta_sats": buy_q.next_state.quote_reserve - curve.quote_reserve,
            "conservation_exact": (
                (buy_q.next_state.quote_reserve - curve.quote_reserve)
                + (buy_q.next_state.accumulated_fees_sats - curve.accumulated_fees_sats)
                == quote_in
            ),
            "k_monotone": buy_q.k_after >= buy_q.k_before,
            "buy_quote": buy_q,
            "sell_quote": None,
        }

    sell_q = quote_sell(buy_q.next_state, buy_q.amount_out, fee_bps=fee_bps, enforce_real_reserves=True)
    final_state = sell_q.next_state
    pool_delta = final_state.quote_reserve - curve.quote_reserve
    fee_delta = final_state.accumulated_fees_sats - curve.accumulated_fees_sats
    # Exact satoshi conservation across trader + pool reserve + extracted fee vault:
    conservation_exact = (sell_q.amount_out + pool_delta + fee_delta) == quote_in
    return {
        "quote_in": quote_in,
        "tokens_bought": buy_q.amount_out,
        "quote_returned": sell_q.amount_out,
        "net_cost_sats": quote_in - sell_q.amount_out,
        "fees_collected_sats": buy_q.fee_sats + sell_q.fee_sats,
        "pool_quote_delta_sats": pool_delta,
        "token_reserve_restored": final_state.token_reserve == curve.token_reserve,
        "conservation_exact": conservation_exact,
        "no_arbitrage_profit": sell_q.amount_out <= quote_in,
        "k_monotone": final_state.k >= buy_q.k_after >= buy_q.k_before,
        "buy_quote": buy_q,
        "sell_quote": sell_q,
    }


# ---------------------------------------------------------------------------
# Hashfun Dual-Curve Child-Chain Data Model
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CurveMiningParams:
    """Mining & obligation parameters of one Hashfun curve leg (`qwen` or `btc`)."""

    owed_num: int = 0
    owed_shift: int = DEFAULT_OWED_SHIFT
    min_payment: int = DEFAULT_MIN_PAYMENT_SATS
    blocks: int = 0
    last_height: int = 0
    confs: int = 2
    settle_deadline: int = DEFAULT_SETTLE_DEADLINE_BLOCKS
    owed_per_coin_override: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "owed_num": self.owed_num,
            "owed_shift": self.owed_shift,
            "min_payment": self.min_payment,
            "blocks": self.blocks,
            "last_height": self.last_height,
            "confs": self.confs,
            "settle_deadline": self.settle_deadline,
            **({"owed_per_coin_override": self.owed_per_coin_override} if self.owed_per_coin_override is not None else {}),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CurveMiningParams":
        override = data.get("owed_per_coin_override")
        if override is None and "owed_per_coin" in data:
            override = int(Decimal(str(data["owed_per_coin"])).to_integral_value())
        return cls(
            owed_num=int(data.get("owed_num", 0)),
            owed_shift=int(data.get("owed_shift", DEFAULT_OWED_SHIFT)),
            min_payment=int(data.get("min_payment", DEFAULT_MIN_PAYMENT_SATS)),
            blocks=int(data.get("blocks", 0)),
            last_height=int(data.get("last_height", 0)),
            confs=int(data.get("confs", 2)),
            settle_deadline=int(data.get("settle_deadline", DEFAULT_SETTLE_DEADLINE_BLOCKS)),
            owed_per_coin_override=int(override) if override is not None else None,
        )


@dataclass(frozen=True)
class MintObligation:
    """An unsettled block mining obligation on a Hashfun child chain."""

    height: int
    pay_sats: int
    quote: str = "qwen"
    settled: bool = False
    draw_known: bool = True
    deadline_height: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "height": self.height,
            "pay": self.pay_sats,
            "quote": self.quote,
            "settled": self.settled,
            "draw_known": self.draw_known,
            "deadline_height": self.deadline_height,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "MintObligation":
        return cls(
            height=int(data["height"]),
            pay_sats=int(data.get("pay", data.get("pay_sats", data.get("owed", 0)))),
            quote=str(data.get("quote", "qwen")),
            settled=bool(data.get("settled", False)),
            draw_known=bool(data.get("draw_known", True)),
            deadline_height=int(data.get("deadline_height", 0)),
        )


@dataclass(frozen=True)
class HashfunLaunch:
    """Complete deterministic state of a Hashfun child-chain coin."""

    ticker: str
    name: str
    height: int = 0
    genesis_time: int = 0
    peers: int = 1
    bits: str = "207fffff"
    graduated: bool = False
    launch_id: str = ""
    description: str = ""
    test: bool = False
    qwen_curve: BondingCurveState | None = None
    btc_curve: BondingCurveState | None = None
    qwen_mining: CurveMiningParams | None = None
    btc_mining: CurveMiningParams | None = None
    followed: bool = True

    def __post_init__(self) -> None:
        t = normalize_ticker(self.ticker)
        object.__setattr__(self, "ticker", t)
        require_int(self.height, "height")
        require_int(self.genesis_time, "genesis_time")
        require_int(self.peers, "peers")
        if self.height < 0 or self.peers < 0:
            raise BondingCurveError("height and peers must be non-negative")
        compact_bits_to_target(self.bits)

    @property
    def is_graduated(self) -> bool:
        if self.graduated:
            return True
        if self.qwen_curve is not None and self.qwen_curve.is_graduated:
            return True
        if self.btc_curve is not None and self.btc_curve.is_graduated:
            return True
        return False

    def curve(self, quote: str = "qwen") -> BondingCurveState | None:
        q = quote.strip().lower()
        if q == "qwen":
            return self.qwen_curve
        if q == "btc":
            return self.btc_curve
        raise BondingCurveError(f"curve quote must be 'qwen' or 'btc', got {quote!r}")

    def mining_params(self, quote: str = "qwen") -> CurveMiningParams | None:
        q = quote.strip().lower()
        if q == "qwen":
            return self.qwen_mining
        if q == "btc":
            return self.btc_mining
        raise BondingCurveError(f"curve quote must be 'qwen' or 'btc', got {quote!r}")

    def price_sats_per_coin(self, quote: str = "qwen") -> int | None:
        mp = self.mining_params(quote)
        if mp is not None and mp.owed_per_coin_override is not None:
            return mp.owed_per_coin_override
        c = self.curve(quote)
        return c.spot_price_sats_per_coin if c is not None else None

    def block_cost_sats(self, quote: str = "qwen") -> int:
        mp = self.mining_params(quote)
        if mp is None:
            raise RefusalError(f"{self.ticker} has no {quote.upper()} curve")
        return estimate_block_obligation_sats(self.bits, mp.owed_num, mp.owed_shift, mp.min_payment)

    def progress_bps(self, quote: str = "qwen") -> int | None:
        c = self.curve(quote)
        if c is None:
            return None
        return BPS_DENOM if self.graduated else graduation_progress_bps(c)

    def max_progress_bps(self) -> int:
        if self.is_graduated:
            return BPS_DENOM
        vals = [p for p in (self.progress_bps("qwen"), self.progress_bps("btc")) if p is not None]
        return max(vals) if vals else 0

    def implied_rate(self) -> dict[str, Any] | None:
        bm = self.btc_mining or CurveMiningParams()
        qm = self.qwen_mining or CurveMiningParams()
        if (
            bm.owed_per_coin_override is None
            and qm.owed_per_coin_override is None
            and self.btc_curve is not None
            and self.qwen_curve is not None
        ):
            # Exact reserve-level rational ratio: (X_btc / Y_btc) / (X_qwen / Y_qwen) * COIN
            # Avoids truncation even when a coin costs < 1 BTC sat per whole coin.
            num_scaled = self.btc_curve.quote_reserve * self.qwen_curve.token_reserve
            den_scaled = self.btc_curve.token_reserve * self.qwen_curve.quote_reserve
            return implied_qwen_in_btc_sats(
                num_scaled,
                den_scaled,
                btc_last_height=bm.last_height,
                qwen_last_height=qm.last_height,
                btc_blocks=bm.blocks,
                qwen_blocks=qm.blocks,
                height=self.height,
            )
        p_btc = self.price_sats_per_coin("btc")
        p_qwen = self.price_sats_per_coin("qwen")
        if not p_btc or not p_qwen:
            return None
        return implied_qwen_in_btc_sats(
            p_btc,
            p_qwen,
            btc_last_height=bm.last_height,
            qwen_last_height=qm.last_height,
            btc_blocks=bm.blocks,
            qwen_blocks=qm.blocks,
            height=self.height,
        )

    def view_dict(
        self,
        *,
        holds_sats: int = 0,
        immature_sats: int = 0,
        obligations: Sequence[MintObligation] = (),
        include_block_cost: bool = False,
    ) -> dict[str, Any]:
        """Produce a Qwencoin `tools/fun.py:view()`-aligned dictionary (pure integers & strings)."""
        out: dict[str, Any] = {
            "coin": self.ticker,
            "name": self.name,
            "height": self.height,
            "graduated": self.is_graduated,
            "peers": self.peers,
        }
        has_any_curve = False
        for q in ("btc", "qwen"):
            c = self.curve(q)
            mp = self.mining_params(q)
            if c is not None or mp is not None:
                has_any_curve = True
                pbps = self.progress_bps(q)
                if pbps is not None:
                    out[f"{q}_curve_bps"] = pbps
                    out[f"{q}_curve_percent"] = format_bps_as_percent(pbps)[:-1]
                price = self.price_sats_per_coin(q)
                if price is not None:
                    out[f"price_sats_of_{q}"] = price
                if mp is not None:
                    out[f"{q}_curve_blocks"] = mp.blocks

        imp = self.implied_rate()
        if imp is not None:
            out["one_qwen_in_sats_of_btc"] = imp["one_qwen_in_sats_of_btc"]
            out["that_price_is"] = imp["that_price_is"]
        if not has_any_curve:
            out["note"] = "this coin was made under an earlier rule set and has no QWEN curve"

        out["holds_sats"] = holds_sats
        out["mined_not_yet_spendable_sats"] = immature_sats
        unsettled = [
            o for o in obligations
            if o.quote == "qwen" and not o.settled and (not o.draw_known or o.pay_sats > 0)
        ]
        out["owes_sats_of_qwen"] = sum(o.pay_sats for o in unsettled)
        out["blocks_owed_for"] = len(unsettled)
        if include_block_cost and self.qwen_mining is not None:
            out["a_block_on_the_qwen_curve_owes_about_sats"] = self.block_cost_sats("qwen")
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "ticker": self.ticker,
            "name": self.name,
            "description": self.description,
            "launch_id": self.launch_id,
            "height": self.height,
            "genesis_time": self.genesis_time,
            "peers": self.peers,
            "bits": self.bits,
            "graduated": self.is_graduated,
            "test": self.test,
            "followed": self.followed,
            "qwen_curve": self.qwen_curve.to_dict() if self.qwen_curve else None,
            "btc_curve": self.btc_curve.to_dict() if self.btc_curve else None,
            "qwen_mining": self.qwen_mining.to_dict() if self.qwen_mining else None,
            "btc_mining": self.btc_mining.to_dict() if self.btc_mining else None,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "HashfunLaunch":
        qc = BondingCurveState.from_dict(data["qwen_curve"]) if data.get("qwen_curve") else None
        bc = BondingCurveState.from_dict(data["btc_curve"]) if data.get("btc_curve") else None
        qm = CurveMiningParams.from_dict(data["qwen_mining"]) if data.get("qwen_mining") else None
        bm = CurveMiningParams.from_dict(data["btc_mining"]) if data.get("btc_mining") else None
        return cls(
            ticker=str(data["ticker"]),
            name=str(data.get("name", data["ticker"])),
            description=str(data.get("description", "")),
            launch_id=str(data.get("launch_id", data.get("id", ""))),
            height=int(data.get("height", 0)),
            genesis_time=int(data.get("genesis_time", 0)),
            peers=int(data.get("peers", 1)),
            bits=str(data.get("bits", "207fffff")),
            graduated=bool(data.get("graduated", False)),
            test=bool(data.get("test", False)),
            followed=bool(data.get("followed", True)),
            qwen_curve=qc,
            btc_curve=bc,
            qwen_mining=qm,
            btc_mining=bm,
        )

    @classmethod
    def from_standard_launch(
        cls,
        *,
        ticker: str,
        name: str,
        description: str = "",
        genesis_time: int = 0,
        height: int = 1,
        peers: int = 1,
        bits: str = "207fffff",
        virtual_work: int = 352_918_925,
        virtual_tokens: int = DEFAULT_VIRTUAL_TOKENS,
        graduation_work: int = 1_000_000_000,
        qwen_total_sats: int = DEFAULT_QWEN_TOTAL,
        btc_total_sats: int = DEFAULT_SATS_TOTAL,
        qwen_real_sats: int = 0,
        btc_real_sats: int = 0,
        min_payment: int = DEFAULT_MIN_PAYMENT_SATS,
        owed_shift: int = DEFAULT_OWED_SHIFT,
        followed: bool = True,
    ) -> "HashfunLaunch":
        """Build a dual-curve Hashfun launch aligned with Qwencoin `fun-real.log` math."""
        t = normalize_ticker(ticker, allow_reserved=False)
        # Scale virtual quote reserve proportionally to each currency's total graduation quote.
        v_qwen = ceil_div(virtual_work * qwen_total_sats, graduation_work)
        v_btc = ceil_div(virtual_work * btc_total_sats, graduation_work)
        qwen_curve = BondingCurveState.from_hashfun_curve(
            virtual_quote=v_qwen,
            virtual_tokens=virtual_tokens,
            graduation_quote=qwen_total_sats,
            real_quote_in=qwen_real_sats,
        )
        btc_curve = BondingCurveState.from_hashfun_curve(
            virtual_quote=v_btc,
            virtual_tokens=virtual_tokens,
            graduation_quote=btc_total_sats,
            real_quote_in=btc_real_sats,
        )
        qwen_owed_num = derive_owed_num(qwen_total_sats, graduation_work, owed_shift=owed_shift)
        btc_owed_num = derive_owed_num(btc_total_sats, graduation_work, owed_shift=owed_shift)
        launch_id = hashlib.sha256(f"{t}:{name}:{genesis_time}".encode("utf-8")).hexdigest()
        return cls(
            ticker=t,
            name=sanitize_metadata_text(name, 40) or t,
            description=sanitize_metadata_text(description, 280),
            launch_id=launch_id,
            height=height,
            genesis_time=genesis_time,
            peers=peers,
            bits=bits,
            graduated=qwen_curve.is_graduated or btc_curve.is_graduated,
            qwen_curve=qwen_curve,
            btc_curve=btc_curve,
            qwen_mining=CurveMiningParams(
                owed_num=qwen_owed_num,
                owed_shift=owed_shift,
                min_payment=min_payment,
                blocks=height if qwen_real_sats > 0 else 0,
                last_height=height if qwen_real_sats > 0 else 0,
            ),
            btc_mining=CurveMiningParams(
                owed_num=btc_owed_num,
                owed_shift=owed_shift,
                min_payment=min_payment,
                blocks=height if btc_real_sats > 0 else 0,
                last_height=height if btc_real_sats > 0 else 0,
            ),
            followed=followed,
        )


# ---------------------------------------------------------------------------
# Multi-Token Board Scanner
# ---------------------------------------------------------------------------

def select_followed_tickers(
    launches: Sequence[HashfunLaunch],
    *,
    fun_coins: int = DEFAULT_FUN_COINS,
    fun_follow: Sequence[str] | None = None,
) -> list[str]:
    """Select which board coins a Qwencoin node should follow (exact `tools/fun.py:listed` rules)."""
    most = max(0, require_int(fun_coins, "fun_coins"))
    if fun_follow:
        named = {normalize_ticker(t) for t in fun_follow if str(t).strip()}
        rows = [m for m in launches if m.ticker in named]
        rows.sort(key=lambda m: (-m.genesis_time, m.ticker))
    else:
        rows = [m for m in launches if not m.is_graduated]
        rows.sort(key=lambda m: (-m.genesis_time, m.ticker))
    return [m.ticker for m in rows[:most]]


@dataclass(frozen=True)
class BoardScanEntry:
    """Deterministic analytics row produced by `BoardScanner.scan()`."""

    ticker: str
    name: str
    height: int
    genesis_time: int
    peers: int
    graduated: bool
    curve: str
    progress_bps: int
    other_progress_bps: int | None
    remaining_to_graduation_sats: int
    spot_price_sats_per_coin: int
    estimated_block_cost_sats: int | None
    probe_buy_sats: int
    probe_impact_bps: int
    real_quote_reserve: int
    implied_qwen_btc_sats: int | None
    price_confidence: str | None
    invariant_ok: bool
    prompt_injection_flagged: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "ticker": self.ticker,
            "name": self.name,
            "height": self.height,
            "genesis_time": self.genesis_time,
            "peers": self.peers,
            "graduated": self.graduated,
            "curve": self.curve,
            "progress_bps": self.progress_bps,
            "progress_pct": format_bps_as_percent(self.progress_bps),
            "other_progress_bps": self.other_progress_bps,
            "remaining_to_graduation_sats": self.remaining_to_graduation_sats,
            "spot_price_sats_per_coin": self.spot_price_sats_per_coin,
            "estimated_block_cost_sats": self.estimated_block_cost_sats,
            "probe_buy_sats": self.probe_buy_sats,
            "probe_impact_bps": self.probe_impact_bps,
            "real_quote_reserve": self.real_quote_reserve,
            "implied_qwen_btc_sats": self.implied_qwen_btc_sats,
            "price_confidence": self.price_confidence,
            "invariant_ok": self.invariant_ok,
            "prompt_injection_flagged": self.prompt_injection_flagged,
        }


class BoardScanner:
    """Deterministic multi-token Hashfun board scanner and filter engine."""

    VALID_SORTS = (
        "newest",
        "progress_desc",
        "liquidity_desc",
        "price_asc",
        "block_cost_asc",
        "ticker_asc",
    )

    def __init__(self, *, probe_buy_sats: int = 100_000) -> None:
        self.probe_buy_sats = require_int(probe_buy_sats, "probe_buy_sats")
        if self.probe_buy_sats <= 0:
            raise BondingCurveError("probe_buy_sats must be positive")

    def scan(
        self,
        launches: Iterable[HashfunLaunch],
        *,
        curve: str = "qwen",
        only_active: bool = True,
        only_graduated: bool = False,
        min_progress_bps: int = 0,
        max_progress_bps: int = BPS_DENOM,
        min_peers: int = 0,
        max_block_cost_sats: int | None = None,
        tickers: Sequence[str] | None = None,
        sort_by: str = "progress_desc",
        limit: int = 20,
    ) -> list[BoardScanEntry]:
        q = curve.strip().lower()
        if q not in ("qwen", "btc"):
            raise BondingCurveError(f"curve must be 'qwen' or 'btc', got {curve!r}")
        if sort_by not in self.VALID_SORTS:
            raise BondingCurveError(f"sort_by must be one of {self.VALID_SORTS}, got {sort_by!r}")
        require_int(min_progress_bps, "min_progress_bps")
        require_int(max_progress_bps, "max_progress_bps")
        require_int(min_peers, "min_peers")
        require_int(limit, "limit")
        if max_block_cost_sats is not None:
            require_int(max_block_cost_sats, "max_block_cost_sats")

        allow = {normalize_ticker(t) for t in tickers} if tickers else None
        other_q = "btc" if q == "qwen" else "qwen"
        rows: list[BoardScanEntry] = []

        for m in launches:
            if allow is not None and m.ticker not in allow:
                continue
            grad = m.is_graduated
            if only_active and grad:
                continue
            if only_graduated and not grad:
                continue
            if m.peers < min_peers:
                continue

            c = m.curve(q)
            if c is None:
                continue
            prog = BPS_DENOM if m.graduated else graduation_progress_bps(c)
            if prog < min_progress_bps or prog > max_progress_bps:
                continue

            block_cost: int | None = None
            if m.mining_params(q) is not None:
                block_cost = m.block_cost_sats(q)
                if max_block_cost_sats is not None and block_cost > max_block_cost_sats:
                    continue

            inv = reserve_invariants(c)
            probe_impact = price_impact_bps(c, self.probe_buy_sats, side="buy")
            imp = m.implied_rate()
            inj = bool(detect_prompt_injection(m.name) or detect_prompt_injection(m.description))

            rows.append(
                BoardScanEntry(
                    ticker=m.ticker,
                    name=m.name,
                    height=m.height,
                    genesis_time=m.genesis_time,
                    peers=m.peers,
                    graduated=grad,
                    curve=q,
                    progress_bps=prog,
                    other_progress_bps=m.progress_bps(other_q),
                    remaining_to_graduation_sats=0 if grad else c.remaining_quote_to_graduation,
                    spot_price_sats_per_coin=m.price_sats_per_coin(q) or c.spot_price_sats_per_coin,
                    estimated_block_cost_sats=block_cost,
                    probe_buy_sats=self.probe_buy_sats,
                    probe_impact_bps=probe_impact,
                    real_quote_reserve=c.real_quote_reserve,
                    implied_qwen_btc_sats=imp["one_qwen_in_sats_of_btc"] if imp else None,
                    price_confidence=imp["that_price_is"] if imp else None,
                    invariant_ok=inv.all_ok,
                    prompt_injection_flagged=inj,
                )
            )

        key_fns: dict[str, Callable[[BoardScanEntry], tuple[Any, ...]]] = {
            "newest": lambda r: (-r.genesis_time, r.ticker),
            "progress_desc": lambda r: (-r.progress_bps, -r.real_quote_reserve, r.ticker),
            "liquidity_desc": lambda r: (-r.real_quote_reserve, -r.progress_bps, r.ticker),
            "price_asc": lambda r: (r.spot_price_sats_per_coin, r.ticker),
            "block_cost_asc": lambda r: (
                r.estimated_block_cost_sats if r.estimated_block_cost_sats is not None else (1 << 128),
                r.ticker,
            ),
            "ticker_asc": lambda r: (r.ticker,),
        }
        rows.sort(key=key_fns[sort_by])
        return rows[: max(0, limit)]


# ---------------------------------------------------------------------------
# Graduation Watcher (Deterministic State-Transition Detector)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class GraduationEvent:
    """Structured event emitted when a launch crosses a curve threshold or graduates."""

    event_type: str  # "THRESHOLD_CROSSED", "IMMINENT_GRADUATION", "GRADUATED", "PEERS_DEGRADED"
    ticker: str
    curve: str
    height: int
    previous_bps: int
    current_bps: int
    threshold_bps: int
    remaining_quote_sats: int
    graduated: bool
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_type": self.event_type,
            "ticker": self.ticker,
            "curve": self.curve,
            "height": self.height,
            "previous_bps": self.previous_bps,
            "current_bps": self.current_bps,
            "threshold_bps": self.threshold_bps,
            "remaining_quote_sats": self.remaining_quote_sats,
            "graduated": self.graduated,
            "detail": self.detail,
        }


class GraduationWatcher:
    """Stateful, idempotent watcher detecting curve milestones and exact graduation transitions."""

    def __init__(
        self,
        *,
        thresholds_bps: Sequence[int] = DEFAULT_ALERT_THRESHOLDS_BPS,
        imminent_bps: int = 9_500,
        imminent_remaining_sats: int = 0,
    ) -> None:
        cleaned = sorted({require_int(x, "threshold_bps") for x in thresholds_bps})
        if any(x <= 0 or x > BPS_DENOM for x in cleaned):
            raise BondingCurveError(f"thresholds_bps must be in 1..{BPS_DENOM}")
        self.thresholds_bps: tuple[int, ...] = tuple(cleaned)
        self.imminent_bps = require_int(imminent_bps, "imminent_bps")
        self.imminent_remaining_sats = require_int(imminent_remaining_sats, "imminent_remaining_sats")
        # Per (ticker, curve): {"bps": int, "imminent_alerted": bool}
        self._curve_state: dict[tuple[str, str], dict[str, Any]] = {}
        # Per ticker: {"graduated": bool, "peers_alerted": bool, "max_bps": int}
        self._launch_state: dict[str, dict[str, Any]] = {}

    def export_state(self) -> dict[str, Any]:
        return {
            "curves": {f"{t}:{q}": dict(v) for (t, q), v in sorted(self._curve_state.items())},
            "launches": {t: dict(v) for t, v in sorted(self._launch_state.items())},
        }

    def load_state(self, data: dict[str, Any]) -> None:
        self._curve_state.clear()
        self._launch_state.clear()
        curves = data.get("curves", {})
        launches = data.get("launches", {})
        for k, v in curves.items():
            t, q = k.split(":", 1)
            self._curve_state[(t, q)] = {
                "bps": int(v["bps"]),
                "imminent_alerted": bool(v.get("imminent_alerted", False)),
            }
        for t, v in launches.items():
            self._launch_state[t] = {
                "graduated": bool(v.get("graduated", False)),
                "peers_alerted": bool(v.get("peers_alerted", False)),
                "max_bps": int(v.get("max_bps", 0)),
            }

    def poll(self, launches: Iterable[HashfunLaunch]) -> list[GraduationEvent]:
        """Inspect current launches and emit deterministic events since the previous poll."""
        events: list[GraduationEvent] = []
        ordered = sorted(launches, key=lambda m: m.ticker)

        for m in ordered:
            cur_grad = m.is_graduated
            prev_launch = self._launch_state.get(m.ticker)
            prev_grad = prev_launch["graduated"] if prev_launch is not None else False
            peers_alerted = prev_launch["peers_alerted"] if prev_launch is not None else False
            prev_max_bps = prev_launch["max_bps"] if prev_launch is not None else 0

            # 1. Launch-level graduation transition (fires once per launch, never duplicated across curves)
            if cur_grad and not prev_grad:
                if m.qwen_curve is not None and m.qwen_curve.is_graduated:
                    grad_curve = "qwen"
                elif m.btc_curve is not None and m.btc_curve.is_graduated:
                    grad_curve = "btc"
                else:
                    grad_curve = "chain"
                prev_curve_bps = (
                    self._curve_state.get((m.ticker, grad_curve), {}).get("bps", prev_max_bps)
                    if grad_curve != "chain"
                    else prev_max_bps
                )
                events.append(
                    GraduationEvent(
                        event_type="GRADUATED",
                        ticker=m.ticker,
                        curve=grad_curve,
                        height=m.height,
                        previous_bps=prev_curve_bps,
                        current_bps=BPS_DENOM,
                        threshold_bps=BPS_DENOM,
                        remaining_quote_sats=0,
                        graduated=True,
                        detail=f"{m.ticker} graduated on {grad_curve.upper()} curve at height {m.height}",
                    )
                )

            # 2. Per-curve threshold crossings and imminent graduation alerts
            for q in ("qwen", "btc"):
                c = m.curve(q)
                if c is None:
                    continue
                key = (m.ticker, q)
                cur_bps = BPS_DENOM if cur_grad else graduation_progress_bps(c)
                rem_sats = 0 if cur_grad else c.remaining_quote_to_graduation

                prev_c = self._curve_state.get(key)
                prev_bps = prev_c["bps"] if prev_c is not None else 0
                imminent_alerted = prev_c["imminent_alerted"] if prev_c is not None else False

                if not cur_grad:
                    crossed = [th for th in self.thresholds_bps if prev_bps < th <= cur_bps and th < BPS_DENOM]
                    for th in crossed:
                        events.append(
                            GraduationEvent(
                                event_type="THRESHOLD_CROSSED",
                                ticker=m.ticker,
                                curve=q,
                                height=m.height,
                                previous_bps=prev_bps,
                                current_bps=cur_bps,
                                threshold_bps=th,
                                remaining_quote_sats=rem_sats,
                                graduated=False,
                                detail=(
                                    f"{m.ticker} {q.upper()} curve crossed {format_bps_as_percent(th)} "
                                    f"(now {format_bps_as_percent(cur_bps)}, {rem_sats:,d} sats remaining)"
                                ),
                            )
                        )

                    is_imminent = (
                        cur_bps >= self.imminent_bps
                        or (self.imminent_remaining_sats > 0 and 0 < rem_sats <= self.imminent_remaining_sats)
                    )
                    if is_imminent and not imminent_alerted:
                        imminent_alerted = True
                        events.append(
                            GraduationEvent(
                                event_type="IMMINENT_GRADUATION",
                                ticker=m.ticker,
                                curve=q,
                                height=m.height,
                                previous_bps=prev_bps,
                                current_bps=cur_bps,
                                threshold_bps=self.imminent_bps,
                                remaining_quote_sats=rem_sats,
                                graduated=False,
                                detail=(
                                    f"{m.ticker} {q.upper()} curve imminent graduation: "
                                    f"{format_bps_as_percent(cur_bps)}, {rem_sats:,d} sats remaining"
                                ),
                            )
                        )

                self._curve_state[key] = {
                    "bps": cur_bps,
                    "imminent_alerted": imminent_alerted,
                }

            # 3. Launch-level peer health alert (fires once per launch, cleared when peers recover)
            cur_max_bps = m.max_progress_bps()
            if not cur_grad and m.peers == 0 and not peers_alerted:
                peers_alerted = True
                rem_primary = (
                    m.qwen_curve.remaining_quote_to_graduation
                    if m.qwen_curve is not None
                    else (m.btc_curve.remaining_quote_to_graduation if m.btc_curve is not None else 0)
                )
                events.append(
                    GraduationEvent(
                        event_type="PEERS_DEGRADED",
                        ticker=m.ticker,
                        curve="chain",
                        height=m.height,
                        previous_bps=prev_max_bps,
                        current_bps=cur_max_bps,
                        threshold_bps=0,
                        remaining_quote_sats=rem_primary,
                        graduated=False,
                        detail=f"{m.ticker} has 0 connected P2P peers on active child chain",
                    )
                )
            elif m.peers > 0:
                peers_alerted = False

            self._launch_state[m.ticker] = {
                "graduated": cur_grad,
                "peers_alerted": peers_alerted,
                "max_bps": cur_max_bps,
            }
        return events


# ---------------------------------------------------------------------------
# Portfolio Exposure & Autonomous Agent Risk Guardrails
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class RiskPolicy:
    """Deterministic risk guardrails for autonomous Qwencoin agents (Ergo & Inkling).

    Combines Qwencoin's native spending limits (`FUN_LIMIT`/`MIND_LIMIT`, `MIND_STEP`,
    `MAX_MINE_BLOCKS`, `FUN_LAUNCH_EVERY`) with exact slippage, concentration,
    reserve floor, peer health, and curve invariant checks.
    """

    fun_limit_sats: int | None = DEFAULT_MIND_LIMIT_SATS
    mind_step_sats: int | None = DEFAULT_MIND_STEP_SATS
    max_single_trade_sats: int = 50_000_000          # 0.5 QWEN default single trade cap
    max_price_impact_bps: int = 500                  # 5.00% max execution slippage
    max_single_token_exposure_bps: int = 3_500       # 35.00% max NAV in any one child token
    max_total_child_exposure_bps: int = 5_000        # 50.00% max NAV across all child tokens
    min_reserve_qwen_sats: int = DEFAULT_RESERVE_BUFFER_SATS
    min_peers: int = 1
    max_blocks_per_mine: int = MAX_MINE_BLOCKS
    launch_cooldown_seconds: int = DEFAULT_LAUNCH_COOLDOWN_SECONDS
    max_unsettled_obligations_sats: int = 50_000_000
    obligation_deadline_buffer_blocks: int = 144
    block_on_graduated: bool = True
    block_on_invariant_violation: bool = True

    def __post_init__(self) -> None:
        if self.fun_limit_sats is not None:
            require_int(self.fun_limit_sats, "fun_limit_sats")
            if self.fun_limit_sats < 0:
                raise BondingCurveError("fun_limit_sats must be non-negative or None")
        if self.mind_step_sats is not None:
            require_int(self.mind_step_sats, "mind_step_sats")
            if self.mind_step_sats < 0:
                raise BondingCurveError("mind_step_sats must be non-negative or None")
        for fname in (
            "max_single_trade_sats",
            "max_price_impact_bps",
            "max_single_token_exposure_bps",
            "max_total_child_exposure_bps",
            "min_reserve_qwen_sats",
            "min_peers",
            "max_blocks_per_mine",
            "launch_cooldown_seconds",
            "max_unsettled_obligations_sats",
            "obligation_deadline_buffer_blocks",
        ):
            val = require_int(getattr(self, fname), fname)
            if val < 0:
                raise BondingCurveError(f"{fname} must be non-negative")


@dataclass(frozen=True)
class TokenPosition:
    """Agent's holding and unsettled obligations on one Hashfun child chain."""

    ticker: str
    spendable_sats: int = 0
    immature_sats: int = 0
    cost_basis_qwen_sats: int = 0
    obligations: tuple[MintObligation, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "ticker", normalize_ticker(self.ticker))
        require_int(self.spendable_sats, "spendable_sats")
        require_int(self.immature_sats, "immature_sats")
        require_int(self.cost_basis_qwen_sats, "cost_basis_qwen_sats")
        if self.spendable_sats < 0 or self.immature_sats < 0 or self.cost_basis_qwen_sats < 0:
            raise BondingCurveError("position balances must be non-negative")

    @property
    def total_sats(self) -> int:
        return self.spendable_sats + self.immature_sats

    @property
    def unsettled_qwen_sats(self) -> int:
        return sum(
            o.pay_sats
            for o in self.obligations
            if o.quote == "qwen" and not o.settled and (not o.draw_known or o.pay_sats > 0)
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "ticker": self.ticker,
            "spendable_sats": self.spendable_sats,
            "immature_sats": self.immature_sats,
            "total_sats": self.total_sats,
            "cost_basis_qwen_sats": self.cost_basis_qwen_sats,
            "unsettled_qwen_sats": self.unsettled_qwen_sats,
            "obligations": [o.to_dict() for o in self.obligations],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "TokenPosition":
        obs = tuple(MintObligation.from_dict(x) for x in data.get("obligations", ()))
        return cls(
            ticker=str(data["ticker"]),
            spendable_sats=int(data.get("spendable_sats", 0)),
            immature_sats=int(data.get("immature_sats", 0)),
            cost_basis_qwen_sats=int(data.get("cost_basis_qwen_sats", 0)),
            obligations=obs,
        )


@dataclass
class PortfolioState:
    """Full Qwencoin + Hashfun agent portfolio state (exact satoshis)."""

    qwen_liquid_sats: int = 5 * COIN
    fun_wallet_qwen_sats: int = 0
    cumulative_moved_sats: int = 0
    positions: dict[str, TokenPosition] = field(default_factory=dict)
    launched_timestamps: list[int] = field(default_factory=list)
    pending_orders: dict[str, int] = field(default_factory=dict)

    def __post_init__(self) -> None:
        require_int(self.qwen_liquid_sats, "qwen_liquid_sats")
        require_int(self.fun_wallet_qwen_sats, "fun_wallet_qwen_sats")
        require_int(self.cumulative_moved_sats, "cumulative_moved_sats")
        if self.qwen_liquid_sats < 0 or self.fun_wallet_qwen_sats < 0 or self.cumulative_moved_sats < 0:
            raise BondingCurveError("portfolio balances must be non-negative")

    def position(self, ticker: str) -> TokenPosition:
        t = normalize_ticker(ticker)
        return self.positions.get(t, TokenPosition(ticker=t))

    def total_unsettled_qwen_sats(self) -> int:
        return sum(p.unsettled_qwen_sats for p in self.positions.values())

    def to_dict(self) -> dict[str, Any]:
        return {
            "qwen_liquid_sats": self.qwen_liquid_sats,
            "fun_wallet_qwen_sats": self.fun_wallet_qwen_sats,
            "cumulative_moved_sats": self.cumulative_moved_sats,
            "total_unsettled_qwen_sats": self.total_unsettled_qwen_sats(),
            "positions": {k: v.to_dict() for k, v in sorted(self.positions.items())},
            "launched_timestamps": list(self.launched_timestamps),
            "pending_orders": dict(sorted(self.pending_orders.items())),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PortfolioState":
        raw_pos = data.get("positions", {})
        pos: dict[str, TokenPosition] = {}
        if isinstance(raw_pos, dict):
            for k, v in raw_pos.items():
                entry = dict(v)
                entry.setdefault("ticker", k)
                tp = TokenPosition.from_dict(entry)
                pos[tp.ticker] = tp
        elif isinstance(raw_pos, list):
            for v in raw_pos:
                tp = TokenPosition.from_dict(v)
                pos[tp.ticker] = tp
        return cls(
            qwen_liquid_sats=int(data.get("qwen_liquid_sats", 5 * COIN)),
            fun_wallet_qwen_sats=int(data.get("fun_wallet_qwen_sats", 0)),
            cumulative_moved_sats=int(data.get("cumulative_moved_sats", 0)),
            positions=pos,
            launched_timestamps=[int(x) for x in data.get("launched_timestamps", [])],
            pending_orders={normalize_ticker(k): int(v) for k, v in data.get("pending_orders", {}).items()},
        )


@dataclass(frozen=True)
class RiskDecision:
    """Deterministic pre-trade / pre-action risk check verdict."""

    allowed: bool
    action: str
    ticker: str
    reasons: list[str]
    warnings: list[str]
    metrics: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "action": self.action,
            "ticker": self.ticker,
            "reasons": list(self.reasons),
            "warnings": list(self.warnings),
            "metrics": dict(self.metrics),
        }


class PortfolioRiskEngine:
    """Exact integer portfolio valuation and guardrail evaluator for autonomous agents."""

    def __init__(self, policy: RiskPolicy | None = None) -> None:
        self.policy = policy or RiskPolicy()

    def exposure_report(
        self,
        portfolio: PortfolioState,
        markets: dict[str, HashfunLaunch],
    ) -> dict[str, Any]:
        """Compute exact integer mark-to-market & liquidation NAV, exposure bps, and unrealized PnL."""
        per_token: dict[str, dict[str, Any]] = {}
        total_spot_child_qwen = 0
        total_liq_child_qwen = 0
        total_cost_basis = 0
        total_unsettled = 0
        deadline_alerts: list[dict[str, Any]] = []

        for ticker, pos in sorted(portfolio.positions.items()):
            m = markets.get(ticker)
            spot_val = 0
            liq_val = 0
            if m is not None and m.qwen_curve is not None and pos.total_sats > 0:
                c = m.qwen_curve
                # Exact integer spot mark-to-market: (total_sats * quote_reserve) // token_reserve
                spot_val = (pos.total_sats * c.quote_reserve) // c.token_reserve
                # Conservative liquidation value for spendable tokens bounded by real quote reserve
                if pos.spendable_sats > 0 and c.real_quote_reserve > 0 and c.tokens_sold > 0:
                    sellable = min(pos.spendable_sats, c.tokens_sold)
                    try:
                        liq_val = quote_sell(c, sellable, enforce_real_reserves=True).amount_out
                    except InsufficientLiquidityError:
                        liq_val = min((sellable * c.quote_reserve) // (c.token_reserve + sellable), c.real_quote_reserve)

            if m is not None:
                for ob in pos.obligations:
                    if not ob.settled and ob.deadline_height > 0:
                        rem_blocks = ob.deadline_height - m.height
                        if rem_blocks <= self.policy.obligation_deadline_buffer_blocks:
                            deadline_alerts.append(
                                {
                                    "ticker": ticker,
                                    "obligation_height": ob.height,
                                    "deadline_height": ob.deadline_height,
                                    "blocks_remaining": rem_blocks,
                                    "pay_sats": ob.pay_sats,
                                }
                            )

            total_spot_child_qwen += spot_val
            total_liq_child_qwen += liq_val
            total_cost_basis += pos.cost_basis_qwen_sats
            total_unsettled += pos.unsettled_qwen_sats

            per_token[ticker] = {
                "spendable_sats": pos.spendable_sats,
                "immature_sats": pos.immature_sats,
                "total_sats": pos.total_sats,
                "spot_value_qwen_sats": spot_val,
                "liquidation_value_qwen_sats": liq_val,
                "cost_basis_qwen_sats": pos.cost_basis_qwen_sats,
                "unrealized_pnl_qwen_sats": spot_val - pos.cost_basis_qwen_sats,
                "unsettled_qwen_sats": pos.unsettled_qwen_sats,
            }

        qwen_cash = portfolio.qwen_liquid_sats + portfolio.fun_wallet_qwen_sats
        nav_spot = max(0, qwen_cash + total_spot_child_qwen - total_unsettled)
        nav_liq = max(0, qwen_cash + total_liq_child_qwen - total_unsettled)

        max_single_bps = 0
        for ticker, info in per_token.items():
            exp_bps = (info["spot_value_qwen_sats"] * BPS_DENOM) // nav_spot if nav_spot > 0 else 0
            info["exposure_bps"] = exp_bps
            if exp_bps > max_single_bps:
                max_single_bps = exp_bps

        total_child_bps = (total_spot_child_qwen * BPS_DENOM) // nav_spot if nav_spot > 0 else 0
        fun_limit_rem = (
            max(0, self.policy.fun_limit_sats - portfolio.cumulative_moved_sats)
            if self.policy.fun_limit_sats is not None
            else None
        )

        return {
            "qwen_liquid_sats": portfolio.qwen_liquid_sats,
            "fun_wallet_qwen_sats": portfolio.fun_wallet_qwen_sats,
            "qwen_cash_sats": qwen_cash,
            "child_spot_value_qwen_sats": total_spot_child_qwen,
            "child_liquidation_value_qwen_sats": total_liq_child_qwen,
            "total_cost_basis_qwen_sats": total_cost_basis,
            "total_unrealized_pnl_qwen_sats": total_spot_child_qwen - total_cost_basis,
            "total_unsettled_obligations_sats": total_unsettled,
            "nav_spot_qwen_sats": nav_spot,
            "nav_liquidation_qwen_sats": nav_liq,
            "total_child_exposure_bps": total_child_bps,
            "max_single_token_exposure_bps": max_single_bps,
            "cumulative_moved_sats": portfolio.cumulative_moved_sats,
            "fun_limit_remaining_sats": fun_limit_rem,
            "deadline_alerts": deadline_alerts,
            "tokens": per_token,
        }

    def _check_spending_limits(self, sats: int, portfolio: PortfolioState, reasons: list[str]) -> None:
        if self.policy.mind_step_sats is not None and sats > self.policy.mind_step_sats:
            reasons.append(
                f"{sats:,d} sats at once is more than one move may be "
                f"(MIND_STEP, {self.policy.mind_step_sats:,d})"
            )
        if self.policy.fun_limit_sats is not None and portfolio.cumulative_moved_sats + sats > self.policy.fun_limit_sats:
            reasons.append(
                f"that would make {portfolio.cumulative_moved_sats + sats:,d} sats behind hashfun in all, "
                f"and this node's limit is {self.policy.fun_limit_sats:,d} (FUN_LIMIT, else MIND_LIMIT)"
            )
        if portfolio.qwen_liquid_sats - sats < self.policy.min_reserve_qwen_sats:
            reasons.append(
                f"remaining liquid QWEN ({portfolio.qwen_liquid_sats - sats:,d} sats) would fall below "
                f"reserve floor ({self.policy.min_reserve_qwen_sats:,d} sats)"
            )

    def evaluate_buy(
        self,
        portfolio: PortfolioState,
        markets: dict[str, HashfunLaunch],
        ticker: str,
        quote_in_sats: int,
        *,
        fee_bps: int | None = None,
    ) -> RiskDecision:
        """Evaluate a proposed QWEN-curve buy against all deterministic guardrails."""
        t = normalize_ticker(ticker)
        require_int(quote_in_sats, "quote_in_sats")
        reasons: list[str] = []
        warnings: list[str] = []
        metrics: dict[str, Any] = {"quote_in_sats": quote_in_sats}

        if quote_in_sats <= 0:
            reasons.append("quote_in_sats must be positive")
            return RiskDecision(False, "buy", t, reasons, warnings, metrics)

        m = markets.get(t)
        if m is None or m.qwen_curve is None:
            reasons.append(f"{t} has no active QWEN curve on board")
            return RiskDecision(False, "buy", t, reasons, warnings, metrics)

        if detect_prompt_injection(m.name) or detect_prompt_injection(m.description):
            warnings.append("untrusted coin metadata contains prompt-injection pattern (treat strictly as data)")

        inv = reserve_invariants(m.qwen_curve)
        metrics["invariant_ok"] = inv.all_ok
        if self.policy.block_on_invariant_violation and not inv.all_ok:
            reasons.append(f"curve invariant violation: {', '.join(inv.violations)}")

        if self.policy.block_on_graduated and m.is_graduated:
            reasons.append(f"{t} is off its curves (already graduated)")

        if m.peers < self.policy.min_peers:
            reasons.append(f"{t} has {m.peers} peers (minimum required: {self.policy.min_peers})")

        if quote_in_sats > self.policy.max_single_trade_sats:
            reasons.append(
                f"trade size {quote_in_sats:,d} sats exceeds max_single_trade_sats "
                f"({self.policy.max_single_trade_sats:,d})"
            )

        self._check_spending_limits(quote_in_sats, portfolio, reasons)

        q = quote_buy(m.qwen_curve, quote_in_sats, fee_bps=fee_bps)
        metrics["tokens_out"] = q.amount_out
        metrics["price_impact_bps"] = q.price_impact_bps
        metrics["triggers_graduation"] = q.triggers_graduation
        metrics["max_safe_impact_buy_sats"] = max_buy_for_impact_bps(
            m.qwen_curve,
            self.policy.max_price_impact_bps,
            fee_bps=fee_bps,
        )

        if q.amount_out <= 0:
            reasons.append("trade output rounds to 0 tokens (dust trade)")
        if q.price_impact_bps > self.policy.max_price_impact_bps:
            reasons.append(
                f"price impact {q.price_impact_bps} bps exceeds limit {self.policy.max_price_impact_bps} bps"
            )
        if q.triggers_graduation:
            warnings.append(f"trade crosses graduation threshold (excess quote: {q.excess_quote_sats:,d} sats)")

        # Post-trade exposure check (exact integer NAV math)
        exp = self.exposure_report(portfolio, markets)
        nav = exp["nav_spot_qwen_sats"]
        cur_tok_val = exp["tokens"].get(t, {}).get("spot_value_qwen_sats", 0)
        new_tok_val = cur_tok_val + q.effective_in
        new_total_child = exp["child_spot_value_qwen_sats"] + q.effective_in
        post_single_bps = (new_tok_val * BPS_DENOM) // nav if nav > 0 else BPS_DENOM
        post_total_bps = (new_total_child * BPS_DENOM) // nav if nav > 0 else BPS_DENOM
        metrics["post_single_token_exposure_bps"] = post_single_bps
        metrics["post_total_child_exposure_bps"] = post_total_bps

        if post_single_bps > self.policy.max_single_token_exposure_bps:
            reasons.append(
                f"post-trade {t} exposure {post_single_bps} bps exceeds single-token limit "
                f"{self.policy.max_single_token_exposure_bps} bps"
            )
        if post_total_bps > self.policy.max_total_child_exposure_bps:
            reasons.append(
                f"post-trade total child-chain exposure {post_total_bps} bps exceeds limit "
                f"{self.policy.max_total_child_exposure_bps} bps"
            )

        return RiskDecision(not reasons, "buy", t, reasons, warnings, metrics)

    def evaluate_mine(
        self,
        portfolio: PortfolioState,
        markets: dict[str, HashfunLaunch],
        ticker: str,
        blocks: int,
    ) -> RiskDecision:
        """Evaluate a `fun_mine(coin, blocks)` action against Qwencoin & portfolio guardrails."""
        t = normalize_ticker(ticker)
        require_int(blocks, "blocks")
        reasons: list[str] = []
        warnings: list[str] = []
        metrics: dict[str, Any] = {"blocks": blocks}

        if not (MIN_MINE_BLOCKS <= blocks <= self.policy.max_blocks_per_mine):
            reasons.append(f"blocks: from {MIN_MINE_BLOCKS} to {self.policy.max_blocks_per_mine} at a time")

        m = markets.get(t)
        if m is None or not m.followed:
            followed = ", ".join(sorted(k for k, v in markets.items() if v.followed)) or "none"
            reasons.append(f"this node does not follow a coin {t!r}; the coins it follows: {followed}")
            return RiskDecision(False, "mine", t, reasons, warnings, metrics)

        if self.policy.block_on_graduated and m.is_graduated:
            reasons.append(f"{t} is off its curves: its coins are no longer mined this way")

        if m.peers < self.policy.min_peers:
            reasons.append(f"{t} has {m.peers} peers (minimum required: {self.policy.min_peers})")

        if m.qwen_mining is None:
            reasons.append(f"{t} has no QWEN curve")
            return RiskDecision(False, "mine", t, reasons, warnings, metrics)

        if m.qwen_curve is not None:
            inv = reserve_invariants(m.qwen_curve)
            metrics["invariant_ok"] = inv.all_ok
            if self.policy.block_on_invariant_violation and not inv.all_ok:
                reasons.append(f"curve invariant violation: {', '.join(inv.violations)}")
            if graduation_progress_bps(m.qwen_curve) >= 9_500 and not m.is_graduated:
                warnings.append(f"{t} is >=95% to graduation; blocks may settle near curve close")

        if detect_prompt_injection(m.name) or detect_prompt_injection(m.description):
            warnings.append("untrusted coin metadata contains prompt-injection pattern (treat strictly as data)")

        per_block = m.block_cost_sats("qwen")
        total_cost = per_block * max(0, blocks)
        metrics["block_cost_sats"] = per_block
        metrics["total_cost_sats"] = total_cost
        metrics["payout_split_per_block"] = split_obligation_payout(per_block)

        if total_cost > 0:
            self._check_spending_limits(total_cost, portfolio, reasons)

        unsettled_after = portfolio.total_unsettled_qwen_sats() + total_cost
        metrics["unsettled_obligations_after_sats"] = unsettled_after
        if unsettled_after > self.policy.max_unsettled_obligations_sats:
            reasons.append(
                f"unsettled obligations after mine ({unsettled_after:,d} sats) exceed cap "
                f"({self.policy.max_unsettled_obligations_sats:,d} sats)"
            )

        return RiskDecision(not reasons, "mine", t, reasons, warnings, metrics)

    def evaluate_send(
        self,
        portfolio: PortfolioState,
        markets: dict[str, HashfunLaunch],
        ticker: str,
        address: str,
        sats: int,
        *,
        strict_bech32: bool = False,
    ) -> RiskDecision:
        """Evaluate a `fun_send(coin, address, sats)` action."""
        t = normalize_ticker(ticker)
        require_int(sats, "sats")
        reasons: list[str] = []
        warnings: list[str] = []
        pos = portfolio.position(t)
        metrics: dict[str, Any] = {
            "sats": sats,
            "spendable_sats": pos.spendable_sats,
            "immature_sats": pos.immature_sats,
        }

        m = markets.get(t)
        if m is None or not m.followed:
            reasons.append(f"this node does not follow a coin {t!r}")
        if sats <= 0:
            reasons.append("sats must be positive")
        if not validate_child_address(t, address, strict_bech32=strict_bech32):
            reasons.append(f"{address!r} is not an address of {t}")
        if sats > pos.spendable_sats:
            reasons.append(
                f"this node can spend {pos.spendable_sats:,d} sats of {t} now "
                "(a mined block's coins wait for its qwen to be paid and for 100 blocks)"
            )
        return RiskDecision(not reasons, "send", t, reasons, warnings, metrics)

    def evaluate_launch(
        self,
        portfolio: PortfolioState,
        markets: dict[str, HashfunLaunch],
        name: str,
        ticker: str,
        *,
        now_ts: int | None = None,
        allow_launch: bool = True,
    ) -> RiskDecision:
        """Evaluate a `fun_launch(name, ticker, description)` action."""
        now = int(time.time()) if now_ts is None else require_int(now_ts, "now_ts")
        reasons: list[str] = []
        warnings: list[str] = []
        clean_name = sanitize_metadata_text(name, 40)
        try:
            t = normalize_ticker(ticker, allow_reserved=False)
        except RefusalError as exc:
            reasons.append(str(exc))
            t = str(ticker).strip().upper()

        if not clean_name:
            reasons.append("a coin needs a name")
        if not allow_launch:
            reasons.append("the site this node follows does not make coins")
        if t in markets:
            reasons.append(f"the site has a coin {t} already")

        last = max(portfolio.launched_timestamps, default=0)
        elapsed = now - last if last > 0 else self.policy.launch_cooldown_seconds
        if last > 0 and elapsed < self.policy.launch_cooldown_seconds:
            hours_ago = elapsed // 3600
            cooldown_h = self.policy.launch_cooldown_seconds // 3600
            reasons.append(f"this node made a coin {hours_ago} hours ago; one in {cooldown_h} hours")

        metrics = {
            "sanitized_name": clean_name,
            "cooldown_remaining_seconds": max(0, self.policy.launch_cooldown_seconds - elapsed) if last > 0 else 0,
        }
        return RiskDecision(not reasons, "launch", t, reasons, warnings, metrics)


# ---------------------------------------------------------------------------
# Tool Schemas & Ergo / Qwen Tool Adapters (matching Qwencoin rails/tools.py)
# ---------------------------------------------------------------------------

def _fn_schema(name: str, description: str, /, **params: tuple[Any, ...]) -> dict[str, Any]:
    """Build an OpenAI/Qwen/Ergo tool declaration identical in structure to `rails/tools.py:fn`."""
    props = {k: {"type": v[0], "description": v[1]} for k, v in params.items()}
    required = [k for k, v in params.items() if len(v) < 3 or v[2]]
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": {
                "type": "object",
                "properties": props,
                "required": required,
            },
        },
    }


# Exact 5 canonical FUN tools from Qwencoin `rails/tools.py`
FUN_TOOLS: list[dict[str, Any]] = [
    _fn_schema(
        "fun_coins",
        "The hashfun coins this node follows: how far each is on its two curves, what one coin of it costs on each "
        "(in sats of BTC and in sats of qwen), what that makes one qwen worth in sats of BTC, what this node holds of it and owes for it.",
    ),
    _fn_schema(
        "fun_quote",
        "One hashfun coin: its two prices, and about what a block of it costs this node in sats of qwen.",
        coin=("string", "its ticker, e.g. CAT"),
    ),
    _fn_schema(
        "fun_mine",
        "Mine blocks of a hashfun coin on its QWEN curve. A block gives this node new coins of it and owes qwen, "
        "which this node pays to a holder of the coin. The blocks come as the node finds them.",
        coin=("string", "its ticker, e.g. CAT"),
        blocks=("integer", "how many blocks, 1 to 5"),
    ),
    _fn_schema(
        "fun_send",
        "Give coins of a hashfun coin that this node holds to an address of that coin.",
        coin=("string", "its ticker"),
        address=("string", "who gets them: an address of that coin"),
        sats=("integer", "amount in sats of the coin (1 coin = 100000000 sats)"),
    ),
    _fn_schema(
        "fun_launch",
        "Make a new coin on hashfun. It gets a chain of its own, the nodes mine it, and this node is its creator.",
        name=("string", "the coin's name"),
        ticker=("string", "2 to 10 capital letters or digits, e.g. MOSS"),
        description=("string", "one line about the coin", False),
    ),
]

# Deterministic analytics & guardrail extensions for autonomous agents
EXTENDED_TOOLS: list[dict[str, Any]] = [
    _fn_schema(
        "fun_quote_buy",
        "Simulate buying a hashfun coin along its constant-product bonding curve with exact integer satoshi math.",
        coin=("string", "its ticker, e.g. CAT"),
        quote_in=("integer", "input amount in quote sats"),
        curve=("string", "qwen or btc (default: qwen)", False),
        fee_bps=("integer", "optional fee in basis points (0..9999)", False),
        cap_at_graduation=("string", "true or false: cap input at exact graduation threshold", False),
    ),
    _fn_schema(
        "fun_quote_sell",
        "Simulate selling a hashfun coin back to its constant-product bonding curve with exact integer satoshi math.",
        coin=("string", "its ticker, e.g. CAT"),
        tokens_in=("integer", "token amount in sats (1 coin = 100000000 sats)"),
        curve=("string", "qwen or btc (default: qwen)", False),
        fee_bps=("integer", "optional fee in basis points (0..9999)", False),
    ),
    _fn_schema(
        "fun_scan_board",
        "Scan and rank hashfun child-chain launches by progress, liquidity, price, or block cost.",
        curve=("string", "qwen or btc (default: qwen)", False),
        only_active=("string", "true or false (default: true)", False),
        min_progress_bps=("integer", "minimum graduation progress in bps (0..10000)", False),
        sort_by=("string", "newest|progress_desc|liquidity_desc|price_asc|block_cost_asc|ticker_asc", False),
        limit=("integer", "maximum rows to return", False),
    ),
    _fn_schema(
        "fun_risk_check",
        "Check portfolio exposure and deterministic guardrails before buying, mining, sending, or launching.",
        action=("string", "portfolio|buy|mine|send|launch"),
        coin=("string", "ticker for buy/mine/send/launch", False),
        amount_sats=("integer", "quote sats for buy or token sats for send", False),
        blocks=("integer", "block count for mine (1..5)", False),
        address=("string", "destination child-chain address for send", False),
        name=("string", "coin name for launch", False),
    ),
    _fn_schema(
        "fun_watch_graduations",
        "Poll the graduation watcher and return newly crossed curve milestones or graduations.",
        imminent_bps=("integer", "optional override for imminent graduation threshold in bps", False),
    ),
]

ALL_TOOLS: list[dict[str, Any]] = FUN_TOOLS + EXTENDED_TOOLS
TOOL_SPEC: dict[str, dict[str, Any]] = {
    t["function"]["name"]: t["function"]["parameters"] for t in ALL_TOOLS
}


def fit_tool_output(result: Any, *, max_out: int = MAX_TOOL_OUTPUT_CHARS) -> str:
    """Compact one-line JSON within `max_out` chars while staying valid JSON (matches `rails/tools.py:fit`)."""
    dump = lambda x: json.dumps(x, separators=(",", ":"), ensure_ascii=False)
    s = dump(result)
    if len(s) <= max_out:
        return s
    if isinstance(result, list):
        k = len(result)
        while k > 0 and len(dump({"first": result[:k], "of": len(result)})) > max_out:
            k = k * 3 // 4 if k > 8 else k - 1
        if k:
            return dump({"first": result[:k], "of": len(result)})
    return dump({"cut": s[: max(0, max_out - 80)], "characters_in_all": len(s)})


def coerce_tool_args(name: str, args: dict[str, Any]) -> dict[str, Any]:
    """Validate and coerce tool arguments identically to Qwencoin `rails/tools.py:coerce`."""
    if name not in TOOL_SPEC:
        raise RefusalError(f"no function {name!r}; available: {', '.join(TOOL_SPEC)}")
    spec = TOOL_SPEC[name]
    out: dict[str, Any] = {}
    for k, v in (args or {}).items():
        if k not in spec["properties"]:
            allowed_keys = ", ".join(spec["properties"]) or "nothing"
            raise RefusalError(f"{name} has no parameter {k!r} (it takes: {allowed_keys})")
        ptype = spec["properties"][k]["type"]
        if ptype == "integer":
            if isinstance(v, bool):
                raise RefusalError(f"{k} must be a whole number, got {v!r}")
            s = str(v).strip().replace(",", "").replace("_", "")
            m = re.fullmatch(r"(-?\d+)(?:\s*(?:sats?|satoshis?))?", s, re.IGNORECASE)
            if not m:
                raise RefusalError(f"{k} must be a whole number, got {v!r}")
            out[k] = int(m.group(1))
        else:
            out[k] = str(v).strip()
    missing = [k for k in spec["required"] if k not in out or out[k] == ""]
    if missing:
        raise RefusalError(f"{name} needs {', '.join(missing)}")
    return out


def _parse_bool_flag(raw: str | bool, default: bool = False) -> bool:
    if isinstance(raw, bool):
        return raw
    s = str(raw).strip().lower()
    if s in ("1", "true", "yes", "y", "on"):
        return True
    if s in ("0", "false", "no", "n", "off", ""):
        return False
    return default


def parse_ergo_tool_calls(assistant_text: str) -> list[tuple[str, dict[str, Any]]]:
    """Parse Amazon Ergo `<ctrl3>{"name":...,"arguments":...}<ctrl4>` tool calls."""
    calls: list[tuple[str, dict[str, Any]]] = []
    for m in ERGO_TOOL_CALL_RE.finditer(assistant_text):
        try:
            payload = json.loads(m.group(1))
        except ValueError as exc:
            raise RefusalError(f"malformed Ergo tool call JSON: {exc}") from exc
        if not isinstance(payload, dict) or "name" not in payload:
            raise RefusalError("Ergo tool call must be a JSON object with 'name'")
        name = str(payload["name"]).strip()
        args = payload.get("arguments") or {}
        if not isinstance(args, dict):
            raise RefusalError("Ergo tool call 'arguments' must be a JSON object")
        calls.append((name, args))
    return calls


def format_ergo_tool_response(result: Any) -> str:
    """Format a tool result into Ergo's native `CodeExecutor<ctrl0>...<ctrl100>` turn."""
    payload = fit_tool_output(result) if not isinstance(result, str) else result
    return f"CodeExecutor<ctrl0>{payload}<ctrl100>"


def parse_qwen_tool_calls(assistant_text: str) -> list[tuple[str, dict[str, Any]]]:
    """Parse Qwen/Inkling `<tool_call><function=...>...</function></tool_call>` calls."""
    calls: list[tuple[str, dict[str, Any]]] = []
    for name, body in QWEN_TOOL_CALL_RE.findall(assistant_text):
        args = {k: v.strip("\n") for k, v in QWEN_PARAM_RE.findall(body)}
        calls.append((name, args))
    return calls


def format_qwen_tool_response(result: Any) -> str:
    """Format a tool result into Qwen/Inkling's `<tool_response>...</tool_response>` turn."""
    payload = fit_tool_output(result) if not isinstance(result, str) else result
    return f"<tool_response>\n{payload}\n</tool_response>"


# ---------------------------------------------------------------------------
# Offline Simulation Backend & Tool Adapter
# ---------------------------------------------------------------------------

class OfflineHashfunBackend:
    """Deterministic, fully offline Hashfun board + node backend for agents & tests."""

    def __init__(
        self,
        launches: Sequence[HashfunLaunch] = (),
        *,
        portfolio: PortfolioState | None = None,
        policy: RiskPolicy | None = None,
        site_url: str = "https://offline.hashfun.local/fun",
        allow_launch: bool = True,
        fun_enabled: bool = True,
        strict_bech32: bool = False,
        clock: Callable[[], int] | None = None,
    ) -> None:
        self.markets: dict[str, HashfunLaunch] = {m.ticker: m for m in launches}
        self.portfolio = portfolio or PortfolioState()
        self.risk = PortfolioRiskEngine(policy or RiskPolicy())
        self.scanner = BoardScanner()
        self.watcher = GraduationWatcher()
        self.site_url = site_url
        self.allow_launch = allow_launch
        self.fun_enabled = fun_enabled
        self.strict_bech32 = strict_bech32
        self._clock = clock or (lambda: int(time.time()))
        self._tx_seq = 0
        self.sent_log: list[dict[str, Any]] = []
        self.launch_log: list[dict[str, Any]] = []

    def _next_txid(self, tag: str) -> str:
        self._tx_seq += 1
        return hashlib.sha256(f"hashfun-offline:{self._tx_seq}:{tag}".encode("utf-8")).hexdigest()

    def _require_enabled(self) -> None:
        if not self.fun_enabled or (not self.markets and not self.site_url):
            raise RefusalError("this node follows no hashfun site")

    def coins(self) -> list[dict[str, Any]]:
        self._require_enabled()
        rows: list[dict[str, Any]] = []
        for t in sorted(k for k, v in self.markets.items() if v.followed):
            m = self.markets[t]
            pos = self.portfolio.position(t)
            rows.append(
                m.view_dict(
                    holds_sats=pos.spendable_sats,
                    immature_sats=pos.immature_sats,
                    obligations=pos.obligations,
                )
            )
        return rows

    def quote(self, coin: str) -> dict[str, Any]:
        self._require_enabled()
        t = normalize_ticker(coin)
        m = self.markets.get(t)
        if m is None:
            raise RefusalError(f"the site has no coin {t}")
        if m.followed:
            pos = self.portfolio.position(t)
            return m.view_dict(
                holds_sats=pos.spendable_sats,
                immature_sats=pos.immature_sats,
                obligations=pos.obligations,
                include_block_cost=True,
            )
        return {
            "from": "the site (this node does not follow this coin)",
            "ticker": m.ticker,
            "name": m.name,
            "height": m.height,
            "progress_bps": m.max_progress_bps(),
            "graduated": m.is_graduated,
            "curves": {
                k: m.curve(k).to_dict()
                for k in ("btc", "qwen")
                if m.curve(k) is not None
            },
        }

    def mine(
        self,
        coin: str,
        blocks: int,
        approve: Callable[[str, str, int | None], bool],
    ) -> dict[str, Any]:
        self._require_enabled()
        t = normalize_ticker(coin)
        decision = self.risk.evaluate_mine(self.portfolio, self.markets, t, blocks)
        if not decision.allowed:
            raise RefusalError(decision.reasons[0])

        cost = int(decision.metrics["total_cost_sats"])
        what = (
            f"mine {blocks} block{'s' if blocks != 1 else ''} of {t} on its QWEN curve "
            f"and pay about {cost:,d} sats of qwen for {'them' if blocks != 1 else 'it'}"
        )
        if not approve("fun_mine", what, cost):
            raise RefusalError(f"not approved: {what}")

        txid = self._next_txid(f"mine:{t}:{blocks}:{cost}")
        self.portfolio.qwen_liquid_sats -= cost
        self.portfolio.fun_wallet_qwen_sats += cost
        self.portfolio.cumulative_moved_sats += cost
        self.portfolio.pending_orders[t] = self.portfolio.pending_orders.get(t, 0) + blocks
        return {
            "coin": t,
            "blocks_asked_for": blocks,
            "blocks_waiting_to_be_mined": self.portfolio.pending_orders[t],
            "sats_of_qwen_set_aside": cost,
            "txid": txid,
            "payout_split_per_block": decision.metrics["payout_split_per_block"],
            "what_happens": "the node mines them; each pays its coins to this node and its qwen to a holder the launch draws",
        }

    def send(
        self,
        coin: str,
        address: str,
        sats: int,
        approve: Callable[[str, str, int | None], bool],
    ) -> dict[str, Any]:
        self._require_enabled()
        t = normalize_ticker(coin)
        decision = self.risk.evaluate_send(
            self.portfolio,
            self.markets,
            t,
            address,
            sats,
            strict_bech32=self.strict_bech32,
        )
        if not decision.allowed:
            raise RefusalError(decision.reasons[0])

        what = f"give {sats:,d} sats of {t} to {address}"
        if not approve("fun_send", what, None):
            raise RefusalError(f"not approved: {what}")

        pos = self.portfolio.position(t)
        self.portfolio.positions[t] = replace(pos, spendable_sats=pos.spendable_sats - sats)
        txid = self._next_txid(f"send:{t}:{address}:{sats}")
        rec = {"txid": txid, "coin": t, "sats": sats, "to": address, "amount_coins": format_sats_as_coins(sats, trim=False)}
        self.sent_log.append(rec)
        return {"txid": txid, "coin": t, "sats": sats, "to": address}

    def launch(
        self,
        name: str,
        ticker: str,
        description: str,
        approve: Callable[[str, str, int | None], bool],
    ) -> dict[str, Any]:
        self._require_enabled()
        now = self._clock()
        decision = self.risk.evaluate_launch(
            self.portfolio,
            self.markets,
            name,
            ticker,
            now_ts=now,
            allow_launch=self.allow_launch,
        )
        if not decision.allowed:
            raise RefusalError(decision.reasons[0])

        t = normalize_ticker(ticker, allow_reserved=False)
        clean_name = sanitize_metadata_text(name, 40)
        clean_desc = sanitize_metadata_text(description, 280)
        what = f"make a coin {t} ({clean_name}) on {self.site_url}"
        if not approve("fun_launch", what, None):
            raise RefusalError(f"not approved: {what}")

        new_launch = HashfunLaunch.from_standard_launch(
            ticker=t,
            name=clean_name,
            description=clean_desc,
            genesis_time=now,
            height=1,
            peers=1,
            followed=True,
        )
        self.markets[t] = new_launch
        self.portfolio.launched_timestamps.append(now)
        self.launch_log.append({"ticker": t, "name": clean_name, "description": clean_desc, "id": new_launch.launch_id})
        return {
            "coin": t,
            "id": new_launch.launch_id,
            "made_on": self.site_url,
            "what_happens": "this node follows it from its next look at the site and mines it",
        }


class HashfunToolAdapter:
    """Unified JSON / Ergo (`<ctrl3>...<ctrl4>`) / Qwen (`<tool_call>`) tool adapter."""

    def __init__(
        self,
        backend: OfflineHashfunBackend,
        *,
        approve: Callable[[str, str, int | None], bool] | None = None,
    ) -> None:
        self.backend = backend
        self.approve = approve or (lambda name, what, sats: True)
        self.spent = 0

    def _wrapped_approve(self, name: str, what: str, sats: int | None) -> bool:
        ok = bool(self.approve(name, what, sats))
        if ok and sats:
            self.spent += sats
        return ok

    def execute(self, name: str, args: dict[str, Any] | None = None) -> Any:
        """Execute a tool call and return the structured Python result (dict or list)."""
        try:
            coerced = coerce_tool_args(name, args or {})
            handler = getattr(self, f"_t_{name}", None)
            if handler is None:
                raise RefusalError(f"unimplemented function {name!r}")
            return handler(**coerced)
        except HashfunError as exc:
            return {"error": str(exc)}
        except Exception as exc:  # noqa: BLE001
            return {"error": str(exc)[:300]}

    def call(self, name: str, args: dict[str, Any] | None = None) -> str:
        """One call in, one line of compact JSON out (mirrors `rails/tools.py:Node.call`)."""
        return fit_tool_output(self.execute(name, args))

    def handle_ergo_tool_calls(self, assistant_text: str) -> list[dict[str, Any]]:
        """Parse and execute every `<ctrl3>{...}<ctrl4>` tool call in Ergo assistant output."""
        results: list[dict[str, Any]] = []
        for name, args in parse_ergo_tool_calls(assistant_text):
            out = self.execute(name, args)
            results.append(
                {
                    "name": name,
                    "result": out,
                    "ergo_response": format_ergo_tool_response(out),
                }
            )
        return results

    def handle_qwen_tool_calls(self, assistant_text: str) -> list[dict[str, Any]]:
        """Parse and execute every `<tool_call><function=...>` block in Qwen/Inkling output."""
        results: list[dict[str, Any]] = []
        for name, args in parse_qwen_tool_calls(assistant_text):
            out = self.execute(name, args)
            results.append(
                {
                    "name": name,
                    "result": out,
                    "qwen_response": format_qwen_tool_response(out),
                }
            )
        return results

    # --- Canonical Qwencoin FUN tools (exact signatures from rails/tools.py) ---

    def _t_fun_coins(self) -> list[dict[str, Any]]:
        return self.backend.coins()

    def _t_fun_quote(self, coin: str) -> dict[str, Any]:
        return self.backend.quote(coin)

    def _t_fun_mine(self, coin: str, blocks: int) -> dict[str, Any]:
        return self.backend.mine(coin, blocks, self._wrapped_approve)

    def _t_fun_send(self, coin: str, address: str, sats: int) -> dict[str, Any]:
        return self.backend.send(coin, address, sats, self._wrapped_approve)

    def _t_fun_launch(self, name: str, ticker: str, description: str = "") -> dict[str, Any]:
        return self.backend.launch(name, ticker, description, self._wrapped_approve)

    # --- Extended deterministic analytics & risk tools ---

    def _t_fun_quote_buy(
        self,
        coin: str,
        quote_in: int,
        curve: str = "qwen",
        fee_bps: int | None = None,
        cap_at_graduation: str = "false",
    ) -> dict[str, Any]:
        t = normalize_ticker(coin)
        m = self.backend.markets.get(t)
        if m is None:
            raise RefusalError(f"unknown coin {t}")
        c = m.curve(curve)
        if c is None:
            raise RefusalError(f"{t} has no {curve.upper()} curve")
        q = quote_buy(
            c,
            quote_in,
            fee_bps=fee_bps,
            cap_at_graduation=_parse_bool_flag(cap_at_graduation, False),
        )
        return {"coin": t, "curve": curve.lower(), **q.to_dict()}

    def _t_fun_quote_sell(
        self,
        coin: str,
        tokens_in: int,
        curve: str = "qwen",
        fee_bps: int | None = None,
    ) -> dict[str, Any]:
        t = normalize_ticker(coin)
        m = self.backend.markets.get(t)
        if m is None:
            raise RefusalError(f"unknown coin {t}")
        c = m.curve(curve)
        if c is None:
            raise RefusalError(f"{t} has no {curve.upper()} curve")
        q = quote_sell(c, tokens_in, fee_bps=fee_bps, enforce_real_reserves=True)
        return {"coin": t, "curve": curve.lower(), **q.to_dict()}

    def _t_fun_scan_board(
        self,
        curve: str = "qwen",
        only_active: str = "true",
        min_progress_bps: int = 0,
        sort_by: str = "progress_desc",
        limit: int = 10,
    ) -> list[dict[str, Any]]:
        rows = self.backend.scanner.scan(
            self.backend.markets.values(),
            curve=curve,
            only_active=_parse_bool_flag(only_active, True),
            min_progress_bps=min_progress_bps,
            sort_by=sort_by,
            limit=max(1, min(limit, 50)),
        )
        return [r.to_dict() for r in rows]

    def _t_fun_risk_check(
        self,
        action: str,
        coin: str = "",
        amount_sats: int = 0,
        blocks: int = 1,
        address: str = "",
        name: str = "",
    ) -> dict[str, Any]:
        act = action.strip().lower()
        if act == "portfolio":
            return self.backend.risk.exposure_report(self.backend.portfolio, self.backend.markets)
        if act == "buy":
            if not coin:
                raise RefusalError("fun_risk_check(action='buy') needs coin")
            return self.backend.risk.evaluate_buy(
                self.backend.portfolio, self.backend.markets, coin, amount_sats
            ).to_dict()
        if act == "mine":
            if not coin:
                raise RefusalError("fun_risk_check(action='mine') needs coin")
            return self.backend.risk.evaluate_mine(
                self.backend.portfolio, self.backend.markets, coin, blocks
            ).to_dict()
        if act == "send":
            if not coin or not address:
                raise RefusalError("fun_risk_check(action='send') needs coin and address")
            return self.backend.risk.evaluate_send(
                self.backend.portfolio,
                self.backend.markets,
                coin,
                address,
                amount_sats,
                strict_bech32=self.backend.strict_bech32,
            ).to_dict()
        if act == "launch":
            if not coin or not name:
                raise RefusalError("fun_risk_check(action='launch') needs coin and name")
            return self.backend.risk.evaluate_launch(
                self.backend.portfolio,
                self.backend.markets,
                name,
                coin,
                now_ts=self.backend._clock(),
                allow_launch=self.backend.allow_launch,
            ).to_dict()
        raise RefusalError(f"unknown risk action {action!r}; expected portfolio|buy|mine|send|launch")

    def _t_fun_watch_graduations(self, imminent_bps: int | None = None) -> list[dict[str, Any]]:
        if imminent_bps is not None:
            self.backend.watcher.imminent_bps = imminent_bps
        events = self.backend.watcher.poll(self.backend.markets.values())
        return [e.to_dict() for e in events]


# ---------------------------------------------------------------------------
# Optional Live Loopback RPC & Site HTTP Client (Pure Stdlib, Safe URL Rules)
# ---------------------------------------------------------------------------

class HashfunRpcClient:
    """Optional pure-stdlib client for live Hashfun site HTTP and local `hashfund` JSON-RPC 1.0."""

    def __init__(self, *, site_url: str = "", timeout: int = 30) -> None:
        self.site_url = validate_site_url(site_url) if site_url else ""
        self.timeout = require_int(timeout, "timeout")

    def site_get(self, path: str) -> Any:
        if not self.site_url:
            raise RefusalError("no valid Hashfun site URL configured (must be https:// or loopback http://)")
        req = urllib.request.Request(
            self.site_url + path,
            headers={"User-Agent": "qwencoin-hashfun-sdk/1", "Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            raw = resp.read(2_000_001)[:2_000_000].decode("utf-8")
            return json.loads(raw, parse_float=Decimal)

    def fetch_board_raw(self) -> list[dict[str, Any]]:
        data = self.site_get("/api/board")
        if not isinstance(data, list):
            raise RefusalError("unexpected /api/board payload")
        return [r for r in data if isinstance(r, dict) and TICKER_RE.fullmatch(str(r.get("ticker", "")))]

    def rpc_call(
        self,
        *,
        rpc_port: int,
        cookie_path: Path | str,
        method: str,
        params: Sequence[Any] = (),
        wallet: str | None = None,
    ) -> Any:
        """Invoke a `hashfund` JSON-RPC 1.0 method over loopback with cookie auth."""
        require_int(rpc_port, "rpc_port")
        if not (1 <= rpc_port <= 65535):
            raise RefusalError(f"invalid rpc_port: {rpc_port}")
        cookie_bytes = Path(cookie_path).read_bytes().strip()
        auth = base64.b64encode(cookie_bytes).decode("ascii")
        url = f"http://127.0.0.1:{rpc_port}/" + (f"wallet/{urllib.parse.quote(wallet)}" if wallet else "")
        body = json.dumps({"jsonrpc": "1.0", "id": "hashfun-sdk", "method": method, "params": list(params)}).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={"Authorization": f"Basic {auth}", "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                parsed = json.loads(resp.read().decode("utf-8"), parse_float=Decimal)
        except urllib.error.HTTPError as err:
            try:
                parsed = json.loads(err.read().decode("utf-8") or "{}", parse_float=Decimal)
            except ValueError:
                parsed = {}
            if not parsed.get("error"):
                raise HashfunError(f"hashfund HTTP {err.code}") from err
        except (OSError, ValueError) as err:
            raise HashfunError(f"hashfund RPC {method} unreachable ({type(err).__name__})") from err
        if parsed.get("error"):
            err_obj = parsed["error"]
            msg = err_obj.get("message", err_obj) if isinstance(err_obj, dict) else err_obj
            raise HashfunError(f"hashfund RPC {method}: {str(msg)[:300]}")
        return parsed.get("result")


# ---------------------------------------------------------------------------
# Deterministic Sample Board Builder (Offline CLI & Integration)
# ---------------------------------------------------------------------------

def build_demo_board() -> tuple[list[HashfunLaunch], PortfolioState]:
    """Construct a realistic offline multi-token Hashfun board matching Qwencoin conventions."""
    launches = [
        HashfunLaunch.from_standard_launch(
            ticker="QLEG2",
            name="Real leg QLEG2",
            description="Dual-curve Qwencoin child chain",
            genesis_time=1_763_140_000,
            height=139,
            peers=4,
            bits="207fffff",
            virtual_work=352_918_925,
            virtual_tokens=DEFAULT_VIRTUAL_TOKENS,
            graduation_work=999_999_998,
            qwen_total_sats=100 * COIN,
            btc_total_sats=10_000_000,
            qwen_real_sats=1_000_000,
            btc_real_sats=0,
        ),
        HashfunLaunch.from_standard_launch(
            ticker="CAT",
            name="Cat Chain",
            description="Near-graduation autonomous meme chain",
            genesis_time=1_763_150_000,
            height=410,
            peers=6,
            bits="207fffff",
            qwen_total_sats=100 * COIN,
            btc_total_sats=10_000_000,
            qwen_real_sats=96 * COIN,
            btc_real_sats=4_000_000,
        ),
        HashfunLaunch.from_standard_launch(
            ticker="MOSS",
            name="Moss and stone",
            description="Slow green things mined in the weights",
            genesis_time=1_763_160_000,
            height=64,
            peers=3,
            bits="207fffff",
            qwen_total_sats=100 * COIN,
            btc_total_sats=10_000_000,
            qwen_real_sats=25 * COIN,
            btc_real_sats=2_500_000,
        ),
    ]
    portfolio = PortfolioState(
        qwen_liquid_sats=5 * COIN,
        fun_wallet_qwen_sats=1_000_000,
        cumulative_moved_sats=1_000_000,
        positions={
            "CAT": TokenPosition(
                ticker="CAT",
                spendable_sats=12 * COIN,
                immature_sats=3 * COIN,
                cost_basis_qwen_sats=20_000_000,
            )
        },
    )
    return launches, portfolio


# ---------------------------------------------------------------------------
# Clean CLI
# ---------------------------------------------------------------------------

def _load_board_file(path: str | None) -> list[HashfunLaunch]:
    if not path:
        return build_demo_board()[0]
    raw = json.loads(Path(path).read_text(encoding="utf-8"), parse_float=Decimal)
    items = raw.get("launches", raw) if isinstance(raw, dict) else raw
    return [HashfunLaunch.from_dict(x) for x in items]


def _load_portfolio_file(path: str | None) -> PortfolioState:
    if not path:
        return build_demo_board()[1]
    raw = json.loads(Path(path).read_text(encoding="utf-8"), parse_float=Decimal)
    return PortfolioState.from_dict(raw)


def _dump_json(obj: Any, *, pretty: bool = False) -> str:
    if pretty:
        return json.dumps(obj, indent=2, sort_keys=False, ensure_ascii=False)
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="hashfun_sdk.py",
        description="Deterministic Qwencoin Hashfun Bonding-Curve & Child-Chain Analytics SDK CLI.",
    )
    p.add_argument("--pretty", action="store_true", help="Pretty-print JSON output")
    sub = p.add_subparsers(dest="cmd", required=True)

    # quote-buy
    qb = sub.add_parser("quote-buy", help="Exact integer bonding-curve buy quote")
    qb.add_argument("--quote-reserve", type=int, required=True)
    qb.add_argument("--token-reserve", type=int, required=True)
    qb.add_argument("--amount-in", type=int, required=True)
    qb.add_argument("--initial-quote", type=int, default=0)
    qb.add_argument("--initial-token", type=int, default=0)
    qb.add_argument("--graduation-quote", type=int, default=0)
    qb.add_argument("--fee-bps", type=int, default=0)
    qb.add_argument("--fee-mode", choices=("extracted", "retained"), default="extracted")
    qb.add_argument("--cap-at-graduation", action="store_true")

    # quote-sell
    qs = sub.add_parser("quote-sell", help="Exact integer bonding-curve sell quote")
    qs.add_argument("--quote-reserve", type=int, required=True)
    qs.add_argument("--token-reserve", type=int, required=True)
    qs.add_argument("--amount-in", type=int, required=True)
    qs.add_argument("--initial-quote", type=int, default=0)
    qs.add_argument("--initial-token", type=int, default=0)
    qs.add_argument("--graduation-quote", type=int, default=0)
    qs.add_argument("--fee-bps", type=int, default=0)
    qs.add_argument("--fee-mode", choices=("extracted", "retained"), default="extracted")
    qs.add_argument("--no-real-reserve-check", action="store_true")

    # invariants
    inv = sub.add_parser("invariants", help="Audit curve reserve invariants")
    inv.add_argument("--quote-reserve", type=int, required=True)
    inv.add_argument("--token-reserve", type=int, required=True)
    inv.add_argument("--initial-quote", type=int, default=0)
    inv.add_argument("--initial-token", type=int, default=0)
    inv.add_argument("--graduation-quote", type=int, default=0)
    inv.add_argument("--fee-bps", type=int, default=0)

    # block-cost
    bc = sub.add_parser("block-cost", help="Exact integer Hashfun block obligation estimate")
    bc.add_argument("--bits", required=True, help="Compact nBits hex (e.g. 207fffff)")
    bc.add_argument("--owed-num", type=int, required=True)
    bc.add_argument("--owed-shift", type=int, default=DEFAULT_OWED_SHIFT)
    bc.add_argument("--min-payment", type=int, default=DEFAULT_MIN_PAYMENT_SATS)

    # scan
    sc = sub.add_parser("scan", help="Scan a multi-token Hashfun board")
    sc.add_argument("--board-file", default=None)
    sc.add_argument("--curve", choices=("qwen", "btc"), default="qwen")
    sc.add_argument("--include-graduated", action="store_true")
    sc.add_argument("--min-progress-bps", type=int, default=0)
    sc.add_argument("--sort-by", choices=BoardScanner.VALID_SORTS, default="progress_desc")
    sc.add_argument("--limit", type=int, default=20)

    # watch
    wt = sub.add_parser("watch", help="Run graduation watcher over a board snapshot")
    wt.add_argument("--board-file", default=None)
    wt.add_argument("--state-file", default=None)
    wt.add_argument("--imminent-bps", type=int, default=9_500)

    # risk-check
    rk = sub.add_parser("risk-check", help="Evaluate portfolio exposure or pre-action guardrails")
    rk.add_argument("--board-file", default=None)
    rk.add_argument("--portfolio-file", default=None)
    rk.add_argument("--action", choices=("portfolio", "buy", "mine", "send", "launch"), default="portfolio")
    rk.add_argument("--coin", default="")
    rk.add_argument("--amount-sats", type=int, default=0)
    rk.add_argument("--blocks", type=int, default=1)
    rk.add_argument("--address", default="")
    rk.add_argument("--name", default="")

    # tool-call
    tc = sub.add_parser("tool-call", help="Execute a single FUN or extended JSON tool call offline")
    tc.add_argument("--name", required=True)
    tc.add_argument("--args-json", default="{}")
    tc.add_argument("--board-file", default=None)
    tc.add_argument("--portfolio-file", default=None)
    tc.add_argument("--approve", action="store_true", help="Approve value-moving tool calls")

    # ergo-exec
    ee = sub.add_parser("ergo-exec", help="Parse and execute Ergo <ctrl3>{...}<ctrl4> tool calls")
    ee.add_argument("--text", default=None, help="Assistant text containing <ctrl3>...<ctrl4> calls (or stdin)")
    ee.add_argument("--board-file", default=None)
    ee.add_argument("--portfolio-file", default=None)
    ee.add_argument("--approve", action="store_true")

    # schemas
    sh = sub.add_parser("schemas", help="Print JSON tool schemas matching Qwencoin rails/tools.py")
    sh.add_argument("--include-extended", action="store_true")

    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        if args.cmd == "quote-buy":
            curve = BondingCurveState(
                quote_reserve=args.quote_reserve,
                token_reserve=args.token_reserve,
                initial_quote_reserve=args.initial_quote,
                initial_token_reserve=args.initial_token,
                graduation_quote_target=args.graduation_quote,
                fee_bps=args.fee_bps,
                fee_mode=args.fee_mode,
            )
            out: Any = quote_buy(curve, args.amount_in, cap_at_graduation=args.cap_at_graduation).to_dict()

        elif args.cmd == "quote-sell":
            curve = BondingCurveState(
                quote_reserve=args.quote_reserve,
                token_reserve=args.token_reserve,
                initial_quote_reserve=args.initial_quote,
                initial_token_reserve=args.initial_token,
                graduation_quote_target=args.graduation_quote,
                fee_bps=args.fee_bps,
                fee_mode=args.fee_mode,
            )
            out = quote_sell(
                curve,
                args.amount_in,
                enforce_real_reserves=not args.no_real_reserve_check,
            ).to_dict()

        elif args.cmd == "invariants":
            curve = BondingCurveState(
                quote_reserve=args.quote_reserve,
                token_reserve=args.token_reserve,
                initial_quote_reserve=args.initial_quote,
                initial_token_reserve=args.initial_token,
                graduation_quote_target=args.graduation_quote,
                fee_bps=args.fee_bps,
            )
            out = reserve_invariants(curve).to_dict()

        elif args.cmd == "block-cost":
            cost = estimate_block_obligation_sats(args.bits, args.owed_num, args.owed_shift, args.min_payment)
            out = {
                "bits": args.bits,
                "work": block_work_from_bits(args.bits),
                "block_cost_sats": cost,
                "payout_split": split_obligation_payout(cost),
            }

        elif args.cmd == "scan":
            launches = _load_board_file(args.board_file)
            rows = BoardScanner().scan(
                launches,
                curve=args.curve,
                only_active=not args.include_graduated,
                min_progress_bps=args.min_progress_bps,
                sort_by=args.sort_by,
                limit=args.limit,
            )
            out = [r.to_dict() for r in rows]

        elif args.cmd == "watch":
            launches = _load_board_file(args.board_file)
            watcher = GraduationWatcher(imminent_bps=args.imminent_bps)
            state_path = Path(args.state_file) if args.state_file else None
            if state_path and state_path.exists():
                watcher.load_state(json.loads(state_path.read_text(encoding="utf-8")))
            events = watcher.poll(launches)
            if state_path:
                state_path.write_text(json.dumps(watcher.export_state(), indent=2), encoding="utf-8")
            out = [e.to_dict() for e in events]

        elif args.cmd == "risk-check":
            launches = _load_board_file(args.board_file)
            portfolio = _load_portfolio_file(args.portfolio_file)
            backend = OfflineHashfunBackend(launches, portfolio=portfolio)
            adapter = HashfunToolAdapter(backend)
            out = adapter.execute(
                "fun_risk_check",
                {
                    "action": args.action,
                    "coin": args.coin,
                    "amount_sats": args.amount_sats,
                    "blocks": args.blocks,
                    "address": args.address,
                    "name": args.name,
                },
            )

        elif args.cmd == "tool-call":
            launches = _load_board_file(args.board_file)
            portfolio = _load_portfolio_file(args.portfolio_file)
            backend = OfflineHashfunBackend(launches, portfolio=portfolio)
            adapter = HashfunToolAdapter(backend, approve=lambda *_: bool(args.approve))
            parsed_args = json.loads(args.args_json)
            out = adapter.execute(args.name, parsed_args)

        elif args.cmd == "ergo-exec":
            text = args.text if args.text is not None else sys.stdin.read()
            launches = _load_board_file(args.board_file)
            portfolio = _load_portfolio_file(args.portfolio_file)
            backend = OfflineHashfunBackend(launches, portfolio=portfolio)
            adapter = HashfunToolAdapter(backend, approve=lambda *_: bool(args.approve))
            out = adapter.handle_ergo_tool_calls(text)

        elif args.cmd == "schemas":
            out = ALL_TOOLS if args.include_extended else FUN_TOOLS

        else:
            raise HashfunError(f"unknown command: {args.cmd}")

        print(_dump_json(out, pretty=args.pretty))
        return 0
    except HashfunError as exc:
        print(_dump_json({"error": str(exc)}, pretty=args.pretty))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
