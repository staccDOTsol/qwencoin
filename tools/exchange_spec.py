"""Canonical fixed-point specification, instrument catalog, custody/exit model,
error codes, rate-limit policy, and JSON schemas for the aichat.fyi Bitcoin-fork
Spot + Price-Perpetuals CLOB Exchange.

All monetary, price, quantity, fee, margin, funding, and P&L calculations use
exact integer fixed-point arithmetic (SCALE = 10**8 = 1 satoshi). Zero floats
enter the matching, risk, or ledger paths.
"""
from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Dict, List, Optional

SCALE = 100_000_000          # 1.00000000 in base units (satoshis)
BPS_DENOM = 10_000           # 1 bps = 0.01% = 1 / 10_000
FUNDING_DENOM = 100_000_000  # 1e-8 funding rate precision (1 bps = 10_000)

# ------------------------------------------------------------------ Canonical Error Codes
ERR_AUTH_MISSING = "ERR_AUTH_MISSING"
ERR_AUTH_INVALID = "ERR_AUTH_INVALID"
ERR_AUTH_EXPIRED = "ERR_AUTH_EXPIRED"
ERR_NONCE_REPLAY = "ERR_NONCE_REPLAY"
ERR_SCOPE_DENIED = "ERR_SCOPE_DENIED"
ERR_RATE_LIMITED = "ERR_RATE_LIMITED"
ERR_STALE_FENCE = "ERR_STALE_FENCE"
ERR_UNKNOWN_INSTRUMENT = "ERR_UNKNOWN_INSTRUMENT"
ERR_INSTRUMENT_HALTED = "ERR_INSTRUMENT_HALTED"
ERR_INSTRUMENT_POST_ONLY = "ERR_INSTRUMENT_POST_ONLY"
ERR_INSTRUMENT_SETTLE_ONLY = "ERR_INSTRUMENT_SETTLE_ONLY"
ERR_INVALID_SIDE = "ERR_INVALID_SIDE"
ERR_INVALID_ORDER_TYPE = "ERR_INVALID_ORDER_TYPE"
ERR_INVALID_TIF = "ERR_INVALID_TIF"
ERR_INVALID_FLAGS = "ERR_INVALID_FLAGS"
ERR_INVALID_PRICE = "ERR_INVALID_PRICE"
ERR_INVALID_QTY = "ERR_INVALID_QTY"
ERR_MIN_NOTIONAL = "ERR_MIN_NOTIONAL"
ERR_POST_ONLY_WOULD_CROSS = "ERR_POST_ONLY_WOULD_CROSS"
ERR_FOK_UNFILLABLE = "ERR_FOK_UNFILLABLE"
ERR_REDUCE_ONLY_SPOT = "ERR_REDUCE_ONLY_SPOT"
ERR_REDUCE_ONLY_REJECT = "ERR_REDUCE_ONLY_REJECT"
ERR_INSUFFICIENT_BALANCE = "ERR_INSUFFICIENT_BALANCE"
ERR_MAX_POSITION_EXCEEDED = "ERR_MAX_POSITION_EXCEEDED"
ERR_CLORDID_CONFLICT = "ERR_CLORDID_CONFLICT"
ERR_ORDER_NOT_FOUND = "ERR_ORDER_NOT_FOUND"
ERR_ORDER_NOT_OPEN = "ERR_ORDER_NOT_OPEN"
ERR_INVALID_AMEND = "ERR_INVALID_AMEND"
ERR_INDEX_OUTAGE = "ERR_INDEX_OUTAGE"
ERR_SETTLEMENT_NOT_FOUND = "ERR_SETTLEMENT_NOT_FOUND"
ERR_SETTLEMENT_INVALID_STATE = "ERR_SETTLEMENT_INVALID_STATE"
ERR_LOCK_VERIFY_FAILED = "ERR_LOCK_VERIFY_FAILED"
ERR_REFUND_LOCKED = "ERR_REFUND_LOCKED"
ERR_DUPLICATE_DEPOSIT = "ERR_DUPLICATE_DEPOSIT"

# ------------------------------------------------------------------ Fixed-Point Helpers
def mul_div_floor(a: int, b: int, d: int) -> int:
    """Exact floor((a * b) / d) for positive divisor d (Python // floors toward -inf)."""
    if d <= 0:
        raise ValueError("divisor must be positive")
    return (a * b) // d


def mul_div_ceil(a: int, b: int, d: int) -> int:
    """Exact ceil((a * b) / d) for non-negative a*b and positive divisor d."""
    if d <= 0:
        raise ValueError("divisor must be positive")
    prod = a * b
    if prod >= 0:
        return (prod + d - 1) // d
    return -((-prod) // d)


def calc_notional_sats(qty_sats: int, price_sats: int, contract_multiplier: int = 1) -> int:
    """Exact quote notional in quote-asset ticks: floor(qty_sats * price_sats * mult / SCALE).
    For linear perps and spot: qty is in base sats (1e-8 base), price is quote ticks per 1.0 base.
    """
    return (qty_sats * price_sats * contract_multiplier) // SCALE


def quote_price_scale(inst: "Instrument") -> int:
    """Price tick divisor converting fixed-point `price_sats` ticks into 1.0 whole quote unit.
    - USD-quoted metals/BTC (`$3648.20` = 364820 cents): 100
    - USD-quoted 4dp FX & copper (`$1.0934` = 10934): 10_000
    - USD-JPY (`159.56` = 15956): 100; USD-CNY/USD-CHF (`6.6540` = 66540): 10_000
    - BTC/QWEN satoshi-quoted pairs: 1
    """
    if inst.quote_asset == "USD":
        return 10_000 if inst.base_asset in ("EUR", "GBP", "XCU") else 100
    if inst.base_asset == "USD" and inst.quote_asset in ("JPY", "CNY", "CHF"):
        return 100 if inst.quote_asset == "JPY" else 10_000
    return 1


def calc_collateral_notional_sats(
    inst: "Instrument",
    qty_sats: int,
    price_sats: int,
    quote_fx_e4: int = 0,
) -> int:
    """Exact notional converted into `inst.collateral_asset` satoshis.
    - When quote_asset == collateral_asset and price_scale == 1 (*-BTC, *-QWEN): qty * price // SCALE.
    - When quote_asset == collateral_asset and price_scale > 1 (e.g. XAU-USD Spot / XAU-USD-LPERP in USD cents,
      or USD-JPY in 1e-2 JPY where 1 whole collateral unit == SCALE satoshis): qty * price * mult // ps.
    - When quote_asset != collateral_asset (e.g. XAU-USD-PERP margined in BTC):
      converts quote ticks into real collateral satoshis via `quote_fx_e4`
      (collateral satoshis * 10_000 per 1.0 whole quote unit, e.g. 16_736_400 when 1 USD = 1673.64 BTC sats).
    """
    ps = quote_price_scale(inst)
    if inst.quote_asset == inst.collateral_asset:
        if ps > 1:
            return (qty_sats * price_sats * inst.contract_multiplier) // ps
        return calc_notional_sats(qty_sats, price_sats, inst.contract_multiplier)
    if int(quote_fx_e4 or 0) <= 0:
        return calc_notional_sats(qty_sats, price_sats, inst.contract_multiplier)
    return (qty_sats * price_sats * inst.contract_multiplier * int(quote_fx_e4)) // (SCALE * ps * 10_000)


def calc_collateral_pnl_sats(
    inst: "Instrument",
    signed_qty_sats: int,
    price_diff_sats: int,
    quote_fx_e4: int = 0,
) -> int:
    """Exact signed P&L in `inst.collateral_asset` satoshis, truncating symmetrically toward zero."""
    raw = signed_qty_sats * price_diff_sats * inst.contract_multiplier
    ps = quote_price_scale(inst)
    if inst.quote_asset == inst.collateral_asset:
        denom = ps if ps > 1 else SCALE
        return (raw // denom) if raw >= 0 else -((-raw) // denom)
    if int(quote_fx_e4 or 0) <= 0:
        return (raw // SCALE) if raw >= 0 else -((-raw) // SCALE)
    denom = SCALE * ps * 10_000
    num = raw * int(quote_fx_e4)
    return (num // denom) if num >= 0 else -((-num) // denom)


def calc_fee_sats(notional_sats: int, fee_bps: int) -> int:
    """Fee rounding policy:
    - Positive fees (taker / positive maker): rounded UP to nearest satoshi (never under-collected).
    - Negative fees (maker rebate): rounded TOWARD ZERO (ceil on negative = floor on abs rebate, never over-paid).
    """
    if fee_bps == 0 or notional_sats <= 0:
        return 0
    if fee_bps > 0:
        return (notional_sats * fee_bps + BPS_DENOM - 1) // BPS_DENOM
    return -((notional_sats * (-fee_bps)) // BPS_DENOM)


def calc_margin_sats(notional_sats: int, margin_bps: int) -> int:
    """Required margin always rounded UP to nearest satoshi for safety."""
    if notional_sats <= 0 or margin_bps <= 0:
        return 0
    return (notional_sats * margin_bps + BPS_DENOM - 1) // BPS_DENOM


# ------------------------------------------------------------------ Canonical Assets & Chains
CANONICAL_ASSETS: Dict[str, dict] = {
    "BTC": {
        "canonical_id": "bip122:000000000019d6689c085ae165831e93/BTC",
        "chain": "btc:main",
        "symbol": "BTC",
        "decimals": 8,
        "htlc_tier": "P2WSH",
        "hrp": "bc",
        "finality_confs": 2,
        "batch_net_eligible": True,
        "reorg_depth_watch": 6,
    },
    "QWEN": {
        "canonical_id": "qwork:main/QWEN",
        "chain": "qwen:main",
        "symbol": "QWEN",
        "decimals": 8,
        "htlc_tier": "P2WSH",
        "hrp": "bc",
        "finality_confs": 6,
        "batch_net_eligible": True,
        "reorg_depth_watch": 12,
    },
    "BCH": {
        "canonical_id": "bip122:000000000019d6689c085ae165831e93-bch/BCH",
        "chain": "bch:main",
        "symbol": "BCH",
        "decimals": 8,
        "htlc_tier": "P2SH-FORKID",
        "hrp": "bitcoincash",
        "finality_confs": 6,
        "batch_net_eligible": True,
        "reorg_depth_watch": 12,
    },
    "FB": {
        "canonical_id": "bip122:fractal-bitcoin/FB",
        "chain": "fb:main",
        "symbol": "FB",
        "decimals": 8,
        "htlc_tier": "P2WSH",
        "hrp": "bc",
        "finality_confs": 12,
        "batch_net_eligible": True,
        "reorg_depth_watch": 24,
    },
    "DGB": {
        "canonical_id": "bip122:digibyte/DGB",
        "chain": "dgb:main",
        "symbol": "DGB",
        "decimals": 8,
        "htlc_tier": "P2WSH",
        "hrp": "dgb",
        "finality_confs": 20,
        "batch_net_eligible": True,
        "reorg_depth_watch": 40,
    },
    "NMC": {
        "canonical_id": "bip122:namecoin/NMC",
        "chain": "nmc:main",
        "symbol": "NMC",
        "decimals": 8,
        "htlc_tier": "P2WSH",
        "hrp": "nc",
        "finality_confs": 6,
        "batch_net_eligible": True,
        "reorg_depth_watch": 12,
    },
    "SYS": {
        "canonical_id": "bip122:syscoin/SYS",
        "chain": "sys:main",
        "symbol": "SYS",
        "decimals": 8,
        "htlc_tier": "P2WSH",
        "hrp": "sys",
        "finality_confs": 6,
        "batch_net_eligible": True,
        "reorg_depth_watch": 12,
    },
    "LANT": {
        "canonical_id": "hashfun:28a1029155111e46b5d9496f2c13f6fdbb2b0d1039bb2283112736360a9eea7c/LANT",
        "chain": "hashfun:LANT",
        "symbol": "LANT",
        "decimals": 8,
        "htlc_tier": "P2WSH",
        "hrp": "lant",
        "finality_confs": 6,
        "batch_net_eligible": True,
        "reorg_depth_watch": 12,
    },
    "XAU": {
        "canonical_id": "hashfun:XAU/pyth:346/Metal.XAU-USD",
        "chain": "hashfun:XAU",
        "symbol": "XAU",
        "decimals": 8,
        "htlc_tier": "P2WSH",
        "hrp": "xau",
        "finality_confs": 6,
        "batch_net_eligible": True,
        "reorg_depth_watch": 12,
        "pyth_lazer_id": 346,
    },
    "XAG": {
        "canonical_id": "hashfun:XAG/pyth:345/Metal.XAG-USD",
        "chain": "hashfun:XAG",
        "symbol": "XAG",
        "decimals": 8,
        "htlc_tier": "P2WSH",
        "hrp": "xag",
        "finality_confs": 6,
        "batch_net_eligible": True,
        "reorg_depth_watch": 12,
        "pyth_lazer_id": 345,
    },
    "XPT": {
        "canonical_id": "hashfun:XPT/pyth:347/Metal.XPT-USD",
        "chain": "hashfun:XPT",
        "symbol": "XPT",
        "decimals": 8,
        "htlc_tier": "P2WSH",
        "hrp": "xpt",
        "finality_confs": 6,
        "batch_net_eligible": True,
        "reorg_depth_watch": 12,
        "pyth_lazer_id": 347,
    },
    "XPD": {
        "canonical_id": "hashfun:XPD/pyth:348/Metal.XPD-USD",
        "chain": "hashfun:XPD",
        "symbol": "XPD",
        "decimals": 8,
        "htlc_tier": "P2WSH",
        "hrp": "xpd",
        "finality_confs": 6,
        "batch_net_eligible": True,
        "reorg_depth_watch": 12,
        "pyth_lazer_id": 348,
    },
    "XCU": {
        "canonical_id": "hashfun:XCU/pyth:Commodities.Index.CU-USD",
        "chain": "hashfun:XCU",
        "symbol": "XCU",
        "decimals": 8,
        "htlc_tier": "P2WSH",
        "hrp": "xcu",
        "finality_confs": 6,
        "batch_net_eligible": True,
        "reorg_depth_watch": 12,
    },
    "USD": {
        "canonical_id": "hashfun:USD/iso4217:USD",
        "chain": "hashfun:USD",
        "symbol": "USD",
        "decimals": 8,
        "htlc_tier": "P2WSH",
        "hrp": "usd",
        "finality_confs": 6,
        "batch_net_eligible": True,
        "reorg_depth_watch": 12,
    },
    "JPY": {
        "canonical_id": "hashfun:JPY/pyth:343/FX.USD-JPY",
        "chain": "hashfun:JPY",
        "symbol": "JPY",
        "decimals": 8,
        "htlc_tier": "P2WSH",
        "hrp": "jpy",
        "finality_confs": 6,
        "batch_net_eligible": True,
        "reorg_depth_watch": 12,
        "pyth_lazer_id": 343,
    },
    "CNY": {
        "canonical_id": "hashfun:CNY/pyth:340/FX.USD-CNH",
        "chain": "hashfun:CNY",
        "symbol": "CNY",
        "decimals": 8,
        "htlc_tier": "P2WSH",
        "hrp": "cny",
        "finality_confs": 6,
        "batch_net_eligible": True,
        "reorg_depth_watch": 12,
        "pyth_lazer_id": 340,
    },
    "EUR": {
        "canonical_id": "pyth:341/FX.EUR-USD",
        "chain": "pyth:oracle",
        "symbol": "EUR",
        "decimals": 8,
        "htlc_tier": "ORACLE_INDEX",
        "hrp": "bc",
        "finality_confs": 2,
        "batch_net_eligible": False,
        "reorg_depth_watch": 6,
        "pyth_lazer_id": 341,
    },
    "GBP": {
        "canonical_id": "pyth:342/FX.GBP-USD",
        "chain": "pyth:oracle",
        "symbol": "GBP",
        "decimals": 8,
        "htlc_tier": "ORACLE_INDEX",
        "hrp": "bc",
        "finality_confs": 2,
        "batch_net_eligible": False,
        "reorg_depth_watch": 6,
        "pyth_lazer_id": 342,
    },
    "CHF": {
        "canonical_id": "pyth:344/FX.USD-CHF",
        "chain": "pyth:oracle",
        "symbol": "CHF",
        "decimals": 8,
        "htlc_tier": "ORACLE_INDEX",
        "hrp": "bc",
        "finality_confs": 2,
        "batch_net_eligible": False,
        "reorg_depth_watch": 6,
        "pyth_lazer_id": 344,
    },
    "LTC": {
        "canonical_id": "bip122:litecoin/LTC",
        "chain": "ltc:main",
        "symbol": "LTC",
        "decimals": 8,
        "htlc_tier": "P2WSH",
        "hrp": "ltc",
        "finality_confs": 6,
        "batch_net_eligible": True,
        "reorg_depth_watch": 12,
        "pyth_lazer_id": 26,
    },
    "DOGE": {
        "canonical_id": "bip122:dogecoin/DOGE",
        "chain": "doge:main",
        "symbol": "DOGE",
        "decimals": 8,
        "htlc_tier": "P2SH",
        "hrp": "doge",
        "finality_confs": 12,
        "batch_net_eligible": True,
        "reorg_depth_watch": 24,
        "pyth_lazer_id": 13,
    },
}


# ------------------------------------------------------------------ Instrument Spec
@dataclass
class Instrument:
    symbol: str
    kind: str                        # "SPOT" | "PERP" | "FUTURE" (dated: no funding, settles to a fixing at expiry_ts)
    base_asset: str
    quote_asset: str
    collateral_asset: str            # For SPOT: quote_asset (buys) / base_asset (sells); for PERP: linear quote/BTC collateral
    payoff: str                      # "SPOT" | "LINEAR"
    contract_multiplier: int         # 1 for 1:1 base units
    tick_size: int                   # quote units per price tick (price_sats % tick_size == 0)
    lot_size: int                    # base sats per lot (qty_sats % lot_size == 0)
    min_notional: int                # minimum quote/collateral units
    maker_fee_bps: int               # negative = rebate, positive = fee (in bps / 10_000)
    taker_fee_bps: int               # positive fee in bps
    state: str = "OPEN"              # "OPEN" | "POST_ONLY" | "HALTED" | "SETTLE_ONLY"
    # Perp risk parameters (ignored for SPOT)
    im_bps: int = 1000               # 10.00% initial margin (10x max leverage)
    mm_bps: int = 500                # 5.00% maintenance margin
    max_leverage_bps: int = 100_000  # 10x = 100_000 bps (10_000 = 1x)
    max_position_sats: int = 500 * SCALE
    funding_interval_sec: int = 28800  # 8 hours (BitMEX standard)
    funding_interest_bps: int = 1      # 0.01% per interval base interest
    funding_clamp_bps: int = 75        # ±0.75% funding clamp
    # Settlement & index parameters
    settle_mode: str = "HTLC"          # "HTLC" | "BATCH_NET_HTLC" | "PERP_MARGIN"
    batch_net_eligible: bool = True
    index_sources: tuple = ("PYTH", "CLOB", "AMM", "FUN")
    otc_in_index: bool = False         # Bilateral OTC is execution venue only; excluded from index by default
    max_index_age_sec: int = 120
    max_index_deviation_bps: int = 500  # 5% outlier filter across sources
    pyth_lazer_id: Optional[int] = None
    display_currency: str = "BTC"      # "USD" for Pyth USD perps, "BTC" / "QWEN" for fork pairs
    feed_tier: str = "PERMISSIONLESS_FORK"  # "PYTH_PEGGED" | "PERMISSIONLESS_FORK"
    expiry_ts: int = 0                 # FUTURE only: trading stops here; the first verified print at or after it is the fixing

    def to_dict(self) -> dict:
        d = asdict(self)
        d["base_canonical"] = CANONICAL_ASSETS.get(self.base_asset, {}).get("canonical_id", f"fork:{self.base_asset}")
        d["quote_canonical"] = CANONICAL_ASSETS.get(self.quote_asset, {}).get("canonical_id", f"fork:{self.quote_asset}")
        d["collateral_canonical"] = CANONICAL_ASSETS.get(self.collateral_asset, {}).get("canonical_id", f"fork:{self.collateral_asset}")
        d["order_types"] = ["LIMIT", "MARKETABLE_LIMIT"]
        d["tifs"] = ["GTC", "IOC", "FOK"]
        d["flags"] = ["post_only", "stp"] + (["reduce_only"] if is_margined(self) else [])
        d["scale"] = SCALE
        d["price_scale"] = quote_price_scale(self)
        return d


def is_margined(inst: "Instrument") -> bool:
    """Positions with margin, marks and liquidations: perpetuals and dated futures."""
    return inst.kind in ("PERP", "FUTURE")


# Dated futures are listed on the underlyings with a fresh on-chain Pyth print (tools/pyth_onchain.py): their
# fixing has to exist at expiry. Quarterly, last Friday of Mar/Jun/Sep/Dec at 08:00 UTC.
FUTURE_UNDERLYINGS = ("BTC", "XAU")


def quarterly_expiries(now_ts: int, n: int = 2) -> List[int]:
    """The next n quarterly expiries strictly more than a day after now_ts."""
    import calendar
    import datetime as _dt
    out: List[int] = []
    t = _dt.datetime.fromtimestamp(int(now_ts), _dt.timezone.utc)
    y, m = t.year, t.month
    while len(out) < n:
        if m in (3, 6, 9, 12):
            last = calendar.monthrange(y, m)[1]
            d = _dt.datetime(y, m, last, 8, 0, tzinfo=_dt.timezone.utc)
            while d.weekday() != 4:  # Friday
                d -= _dt.timedelta(days=1)
            ts = int(d.timestamp())
            if ts > int(now_ts) + 86_400:
                out.append(ts)
        m += 1
        if m == 13:
            y, m = y + 1, 1
    return out


def future_instrument(base: str, expiry_ts: int) -> "Instrument":
    """A dated future on base/USD, margined in BTC like its perpetual, expiring at expiry_ts (UTC)."""
    import dataclasses
    import datetime as _dt
    base = base.strip().upper()
    perp = next((i for i in default_instruments() if i.symbol == f"{base}-USD-PERP"), None)
    if perp is None:
        raise ValueError(f"no {base}-USD-PERP to model a {base} future on")
    day = _dt.datetime.fromtimestamp(int(expiry_ts), _dt.timezone.utc).strftime("%y%m%d")
    return dataclasses.replace(perp, symbol=f"{base}-USD-{day}", kind="FUTURE", expiry_ts=int(expiry_ts),
                               funding_interest_bps=0, funding_clamp_bps=0, state="OPEN")


def default_instruments() -> List[Instrument]:
    """Production Bitcoin-fork Spot + Linear Price-Perpetuals instrument catalog."""
    return [
        # ---- Spot CLOB Pairs (HTLC + Batch-Netting eligible) ----
        Instrument(
            symbol="QWEN-BTC", kind="SPOT", base_asset="QWEN", quote_asset="BTC",
            collateral_asset="BTC", payoff="SPOT", contract_multiplier=1,
            tick_size=10, lot_size=1_000_000, min_notional=1_000,
            maker_fee_bps=-1, taker_fee_bps=5,
            settle_mode="BATCH_NET_HTLC", batch_net_eligible=True,
            index_sources=("CLOB", "AMM", "FUN"),
        ),
        Instrument(
            symbol="BCH-BTC", kind="SPOT", base_asset="BCH", quote_asset="BTC",
            collateral_asset="BTC", payoff="SPOT", contract_multiplier=1,
            tick_size=100, lot_size=100_000, min_notional=1_000,
            maker_fee_bps=-1, taker_fee_bps=5,
            settle_mode="BATCH_NET_HTLC", batch_net_eligible=True,
            index_sources=("CLOB", "AMM"),
        ),
        Instrument(
            symbol="FB-BTC", kind="SPOT", base_asset="FB", quote_asset="BTC",
            collateral_asset="BTC", payoff="SPOT", contract_multiplier=1,
            tick_size=10, lot_size=100_000, min_notional=1_000,
            maker_fee_bps=-1, taker_fee_bps=5,
            settle_mode="BATCH_NET_HTLC", batch_net_eligible=True,
            index_sources=("CLOB", "AMM"),
        ),
        Instrument(
            symbol="DGB-BTC", kind="SPOT", base_asset="DGB", quote_asset="BTC",
            collateral_asset="BTC", payoff="SPOT", contract_multiplier=1,
            tick_size=1, lot_size=10_000_000, min_notional=1_000,
            maker_fee_bps=-1, taker_fee_bps=5,
            settle_mode="BATCH_NET_HTLC", batch_net_eligible=True,
            index_sources=("CLOB", "AMM"),
        ),
        Instrument(
            symbol="LANT-QWEN", kind="SPOT", base_asset="LANT", quote_asset="QWEN",
            collateral_asset="QWEN", payoff="SPOT", contract_multiplier=1,
            tick_size=1, lot_size=10_000_000, min_notional=10_000,
            maker_fee_bps=-1, taker_fee_bps=5,
            settle_mode="BATCH_NET_HTLC", batch_net_eligible=True,
            index_sources=("CLOB", "FUN", "AMM"),
        ),
        # ---- Linear Price Perpetuals (BTC- or QWEN-margined, BitMEX-style) ----
        Instrument(
            symbol="QWEN-BTC-PERP", kind="PERP", base_asset="QWEN", quote_asset="BTC",
            collateral_asset="BTC", payoff="LINEAR", contract_multiplier=1,
            tick_size=10, lot_size=1_000_000, min_notional=1_000,
            maker_fee_bps=-1, taker_fee_bps=5,
            im_bps=1000, mm_bps=500, max_leverage_bps=100_000,
            max_position_sats=100_000 * SCALE,
            funding_interval_sec=28800, funding_interest_bps=1, funding_clamp_bps=75,
            settle_mode="PERP_MARGIN", batch_net_eligible=False,
            index_sources=("CLOB", "AMM", "FUN"),
        ),
        Instrument(
            symbol="BCH-BTC-PERP", kind="PERP", base_asset="BCH", quote_asset="BTC",
            collateral_asset="BTC", payoff="LINEAR", contract_multiplier=1,
            tick_size=100, lot_size=100_000, min_notional=1_000,
            maker_fee_bps=-1, taker_fee_bps=5,
            im_bps=1000, mm_bps=500, max_leverage_bps=100_000,
            max_position_sats=10_000 * SCALE,
            funding_interval_sec=28800, funding_interest_bps=1, funding_clamp_bps=75,
            settle_mode="PERP_MARGIN", batch_net_eligible=False,
            index_sources=("CLOB", "AMM"),
        ),
        Instrument(
            symbol="FB-BTC-PERP", kind="PERP", base_asset="FB", quote_asset="BTC",
            collateral_asset="BTC", payoff="LINEAR", contract_multiplier=1,
            tick_size=10, lot_size=100_000, min_notional=1_000,
            maker_fee_bps=-1, taker_fee_bps=5,
            im_bps=1500, mm_bps=750, max_leverage_bps=66_667,
            max_position_sats=50_000 * SCALE,
            funding_interval_sec=28800, funding_interest_bps=1, funding_clamp_bps=75,
            settle_mode="PERP_MARGIN", batch_net_eligible=False,
            index_sources=("CLOB", "AMM"),
        ),
        Instrument(
            symbol="LANT-QWEN-PERP", kind="PERP", base_asset="LANT", quote_asset="QWEN",
            collateral_asset="QWEN", payoff="LINEAR", contract_multiplier=1,
            tick_size=1, lot_size=10_000_000, min_notional=10_000,
            maker_fee_bps=-1, taker_fee_bps=5,
            im_bps=2000, mm_bps=1000, max_leverage_bps=50_000,
            max_position_sats=10_000_000 * SCALE,
            funding_interval_sec=28800, funding_interest_bps=1, funding_clamp_bps=75,
            settle_mode="PERP_MARGIN", batch_net_eligible=False,
            index_sources=("CLOB", "FUN", "AMM"),
            display_currency="QWEN", feed_tier="PERMISSIONLESS_FORK",
        ),
        # ---- Pyth-Pegged BitcoinMEX Perpetuals (USD display, BTC collateral, Pyth consensus oracle) ----
        Instrument(
            symbol="BTC-USD-PERP", kind="PERP", base_asset="BTC", quote_asset="USD",
            collateral_asset="BTC", payoff="LINEAR", contract_multiplier=1,
            tick_size=10, lot_size=100_000, min_notional=1_000,
            maker_fee_bps=-1, taker_fee_bps=5,
            im_bps=100, mm_bps=50, max_leverage_bps=1_000_000,
            max_position_sats=1_000 * SCALE,
            funding_interval_sec=28800, funding_interest_bps=1, funding_clamp_bps=75,
            settle_mode="PERP_MARGIN", batch_net_eligible=False,
            index_sources=("PYTH", "CLOB"),
            pyth_lazer_id=1, display_currency="USD", feed_tier="PYTH_PEGGED",
        ),
        Instrument(
            symbol="XAU-USD-PERP", kind="PERP", base_asset="XAU", quote_asset="USD",
            collateral_asset="BTC", payoff="LINEAR", contract_multiplier=1,
            tick_size=10, lot_size=1_000_000, min_notional=1_000,
            maker_fee_bps=-1, taker_fee_bps=5,
            im_bps=200, mm_bps=100, max_leverage_bps=500_000,
            max_position_sats=5_000 * SCALE,
            funding_interval_sec=28800, funding_interest_bps=1, funding_clamp_bps=75,
            settle_mode="PERP_MARGIN", batch_net_eligible=False,
            index_sources=("PYTH", "CLOB"),
            pyth_lazer_id=346, display_currency="USD", feed_tier="PYTH_PEGGED",
        ),
        Instrument(
            symbol="XAG-USD-PERP", kind="PERP", base_asset="XAG", quote_asset="USD",
            collateral_asset="BTC", payoff="LINEAR", contract_multiplier=1,
            tick_size=1, lot_size=10_000_000, min_notional=1_000,
            maker_fee_bps=-1, taker_fee_bps=5,
            im_bps=250, mm_bps=125, max_leverage_bps=400_000,
            max_position_sats=50_000 * SCALE,
            funding_interval_sec=28800, funding_interest_bps=1, funding_clamp_bps=75,
            settle_mode="PERP_MARGIN", batch_net_eligible=False,
            index_sources=("PYTH", "CLOB"),
            pyth_lazer_id=345, display_currency="USD", feed_tier="PYTH_PEGGED",
        ),
        Instrument(
            symbol="XPT-USD-PERP", kind="PERP", base_asset="XPT", quote_asset="USD",
            collateral_asset="BTC", payoff="LINEAR", contract_multiplier=1,
            tick_size=10, lot_size=1_000_000, min_notional=1_000,
            maker_fee_bps=-1, taker_fee_bps=5,
            im_bps=250, mm_bps=125, max_leverage_bps=400_000,
            max_position_sats=5_000 * SCALE,
            funding_interval_sec=28800, funding_interest_bps=1, funding_clamp_bps=75,
            settle_mode="PERP_MARGIN", batch_net_eligible=False,
            index_sources=("PYTH", "CLOB"),
            pyth_lazer_id=347, display_currency="USD", feed_tier="PYTH_PEGGED",
        ),
        Instrument(
            symbol="XPD-USD-PERP", kind="PERP", base_asset="XPD", quote_asset="USD",
            collateral_asset="BTC", payoff="LINEAR", contract_multiplier=1,
            tick_size=10, lot_size=1_000_000, min_notional=1_000,
            maker_fee_bps=-1, taker_fee_bps=5,
            im_bps=300, mm_bps=150, max_leverage_bps=333_333,
            max_position_sats=5_000 * SCALE,
            funding_interval_sec=28800, funding_interest_bps=1, funding_clamp_bps=75,
            settle_mode="PERP_MARGIN", batch_net_eligible=False,
            index_sources=("PYTH", "CLOB"),
            pyth_lazer_id=348, display_currency="USD", feed_tier="PYTH_PEGGED",
        ),
        Instrument(
            symbol="XCU-USD-PERP", kind="PERP", base_asset="XCU", quote_asset="USD",
            collateral_asset="BTC", payoff="LINEAR", contract_multiplier=1,
            tick_size=10, lot_size=10_000_000, min_notional=1_000,
            maker_fee_bps=-1, taker_fee_bps=5,
            im_bps=300, mm_bps=150, max_leverage_bps=333_333,
            max_position_sats=500_000 * SCALE,
            funding_interval_sec=28800, funding_interest_bps=1, funding_clamp_bps=75,
            settle_mode="PERP_MARGIN", batch_net_eligible=False,
            index_sources=("PYTH", "CLOB"),
            display_currency="USD", feed_tier="PYTH_PEGGED",
        ),
        # ---- Sovereign FX Pyth Perpetuals (JPY, CNY, EUR, GBP, CHF — BTC-margined) ----
        Instrument(
            symbol="USD-JPY-PERP", kind="PERP", base_asset="USD", quote_asset="JPY",
            collateral_asset="BTC", payoff="LINEAR", contract_multiplier=1,
            tick_size=1, lot_size=10_000_000, min_notional=1_000,
            maker_fee_bps=-1, taker_fee_bps=5,
            im_bps=200, mm_bps=100, max_leverage_bps=500_000,
            max_position_sats=1_000_000 * SCALE,
            funding_interval_sec=28800, funding_interest_bps=1, funding_clamp_bps=75,
            settle_mode="PERP_MARGIN", batch_net_eligible=False,
            index_sources=("PYTH", "CLOB"),
            pyth_lazer_id=343, display_currency="JPY", feed_tier="PYTH_PEGGED",
        ),
        Instrument(
            symbol="USD-CNY-PERP", kind="PERP", base_asset="USD", quote_asset="CNY",
            collateral_asset="BTC", payoff="LINEAR", contract_multiplier=1,
            tick_size=10, lot_size=10_000_000, min_notional=1_000,
            maker_fee_bps=-1, taker_fee_bps=5,
            im_bps=200, mm_bps=100, max_leverage_bps=500_000,
            max_position_sats=1_000_000 * SCALE,
            funding_interval_sec=28800, funding_interest_bps=1, funding_clamp_bps=75,
            settle_mode="PERP_MARGIN", batch_net_eligible=False,
            index_sources=("PYTH", "CLOB"),
            pyth_lazer_id=340, display_currency="CNY", feed_tier="PYTH_PEGGED",
        ),
        Instrument(
            symbol="EUR-USD-PERP", kind="PERP", base_asset="EUR", quote_asset="USD",
            collateral_asset="BTC", payoff="LINEAR", contract_multiplier=1,
            tick_size=1, lot_size=10_000_000, min_notional=1_000,
            maker_fee_bps=-1, taker_fee_bps=5,
            im_bps=200, mm_bps=100, max_leverage_bps=500_000,
            max_position_sats=1_000_000 * SCALE,
            funding_interval_sec=28800, funding_interest_bps=1, funding_clamp_bps=75,
            settle_mode="PERP_MARGIN", batch_net_eligible=False,
            index_sources=("PYTH", "CLOB"),
            pyth_lazer_id=341, display_currency="USD", feed_tier="PYTH_PEGGED",
        ),
        Instrument(
            symbol="GBP-USD-PERP", kind="PERP", base_asset="GBP", quote_asset="USD",
            collateral_asset="BTC", payoff="LINEAR", contract_multiplier=1,
            tick_size=1, lot_size=10_000_000, min_notional=1_000,
            maker_fee_bps=-1, taker_fee_bps=5,
            im_bps=200, mm_bps=100, max_leverage_bps=500_000,
            max_position_sats=1_000_000 * SCALE,
            funding_interval_sec=28800, funding_interest_bps=1, funding_clamp_bps=75,
            settle_mode="PERP_MARGIN", batch_net_eligible=False,
            index_sources=("PYTH", "CLOB"),
            pyth_lazer_id=342, display_currency="USD", feed_tier="PYTH_PEGGED",
        ),
        Instrument(
            symbol="USD-CHF-PERP", kind="PERP", base_asset="USD", quote_asset="CHF",
            collateral_asset="BTC", payoff="LINEAR", contract_multiplier=1,
            tick_size=1, lot_size=10_000_000, min_notional=1_000,
            maker_fee_bps=-1, taker_fee_bps=5,
            im_bps=200, mm_bps=100, max_leverage_bps=500_000,
            max_position_sats=1_000_000 * SCALE,
            funding_interval_sec=28800, funding_interest_bps=1, funding_clamp_bps=75,
            settle_mode="PERP_MARGIN", batch_net_eligible=False,
            index_sources=("PYTH", "CLOB"),
            pyth_lazer_id=344, display_currency="CHF", feed_tier="PYTH_PEGGED",
        ),
        # ---- Sovereign Peg Chain Spot Pairs (HTLC P2WSH Atomic Settlement vs BTC) ----
        *[
            Instrument(
                symbol=f"{tk}-BTC", kind="SPOT", base_asset=tk, quote_asset="BTC",
                collateral_asset="BTC", payoff="SPOT", contract_multiplier=1,
                tick_size=1, lot_size=1_000_000, min_notional=1_000,
                maker_fee_bps=-1, taker_fee_bps=5,
                settle_mode="BATCH_NET_HTLC", batch_net_eligible=True,
                index_sources=("PYTH", "CLOB", "AMM", "FUN"),
                display_currency="BTC", feed_tier="PYTH_PEGGED",
            )
            for tk in ("USD", "JPY", "CNY", "XAU", "XAG", "XPT", "XPD", "XCU")
        ],
        Instrument(
            symbol="DGB-BTC-PERP", kind="PERP", base_asset="DGB", quote_asset="BTC",
            collateral_asset="BTC", payoff="LINEAR", contract_multiplier=1,
            tick_size=1, lot_size=10_000_000, min_notional=1_000,
            maker_fee_bps=-1, taker_fee_bps=5,
            im_bps=1000, mm_bps=500, max_leverage_bps=100_000,
            max_position_sats=50_000_000 * SCALE,
            funding_interval_sec=28800, funding_interest_bps=1, funding_clamp_bps=75,
            settle_mode="PERP_MARGIN", batch_net_eligible=False,
            index_sources=("PYTH", "CLOB", "AMM"),
            pyth_lazer_id=250, display_currency="BTC", feed_tier="PYTH_PEGGED",
        ),
        Instrument(
            symbol="LANT-BTC", kind="SPOT", base_asset="LANT", quote_asset="BTC",
            collateral_asset="BTC", payoff="SPOT", contract_multiplier=1,
            tick_size=1, lot_size=10_000_000, min_notional=1_000,
            maker_fee_bps=-1, taker_fee_bps=5,
            settle_mode="BATCH_NET_HTLC", batch_net_eligible=True,
            index_sources=("CLOB", "FUN", "AMM"),
            display_currency="BTC", feed_tier="PERMISSIONLESS_FORK",
        ),
        Instrument(
            symbol="LANT-BTC-PERP", kind="PERP", base_asset="LANT", quote_asset="BTC",
            collateral_asset="BTC", payoff="LINEAR", contract_multiplier=1,
            tick_size=1, lot_size=10_000_000, min_notional=1_000,
            maker_fee_bps=-1, taker_fee_bps=5,
            im_bps=2000, mm_bps=1000, max_leverage_bps=50_000,
            max_position_sats=10_000_000 * SCALE,
            funding_interval_sec=28800, funding_interest_bps=1, funding_clamp_bps=75,
            settle_mode="PERP_MARGIN", batch_net_eligible=False,
            index_sources=("CLOB", "FUN", "AMM"),
            display_currency="BTC", feed_tier="PERMISSIONLESS_FORK",
        ),
        # ---- Two-Sided Sovereign-Peg Spot Pairs (settled in real L1 USD / JPY / CNY chains) ----
        Instrument(
            symbol="XAU-USD", kind="SPOT", base_asset="XAU", quote_asset="USD",
            collateral_asset="USD", payoff="SPOT", contract_multiplier=1,
            tick_size=10, lot_size=1_000_000, min_notional=100,
            maker_fee_bps=-1, taker_fee_bps=5,
            settle_mode="BATCH_NET_HTLC", batch_net_eligible=True,
            index_sources=("PYTH", "CLOB", "AMM"),
            pyth_lazer_id=346, display_currency="USD", feed_tier="PYTH_PEGGED",
        ),
        Instrument(
            symbol="XAG-USD", kind="SPOT", base_asset="XAG", quote_asset="USD",
            collateral_asset="USD", payoff="SPOT", contract_multiplier=1,
            tick_size=1, lot_size=10_000_000, min_notional=100,
            maker_fee_bps=-1, taker_fee_bps=5,
            settle_mode="BATCH_NET_HTLC", batch_net_eligible=True,
            index_sources=("PYTH", "CLOB", "AMM"),
            pyth_lazer_id=345, display_currency="USD", feed_tier="PYTH_PEGGED",
        ),
        Instrument(
            symbol="XPT-USD", kind="SPOT", base_asset="XPT", quote_asset="USD",
            collateral_asset="USD", payoff="SPOT", contract_multiplier=1,
            tick_size=10, lot_size=1_000_000, min_notional=100,
            maker_fee_bps=-1, taker_fee_bps=5,
            settle_mode="BATCH_NET_HTLC", batch_net_eligible=True,
            index_sources=("PYTH", "CLOB", "AMM"),
            pyth_lazer_id=347, display_currency="USD", feed_tier="PYTH_PEGGED",
        ),
        Instrument(
            symbol="XPD-USD", kind="SPOT", base_asset="XPD", quote_asset="USD",
            collateral_asset="USD", payoff="SPOT", contract_multiplier=1,
            tick_size=10, lot_size=1_000_000, min_notional=100,
            maker_fee_bps=-1, taker_fee_bps=5,
            settle_mode="BATCH_NET_HTLC", batch_net_eligible=True,
            index_sources=("PYTH", "CLOB", "AMM"),
            pyth_lazer_id=348, display_currency="USD", feed_tier="PYTH_PEGGED",
        ),
        Instrument(
            symbol="XCU-USD", kind="SPOT", base_asset="XCU", quote_asset="USD",
            collateral_asset="USD", payoff="SPOT", contract_multiplier=1,
            tick_size=10, lot_size=10_000_000, min_notional=1_000,
            maker_fee_bps=-1, taker_fee_bps=5,
            settle_mode="BATCH_NET_HTLC", batch_net_eligible=True,
            index_sources=("PYTH", "CLOB", "AMM"),
            display_currency="USD", feed_tier="PYTH_PEGGED",
        ),
        Instrument(
            symbol="USD-JPY", kind="SPOT", base_asset="USD", quote_asset="JPY",
            collateral_asset="JPY", payoff="SPOT", contract_multiplier=1,
            tick_size=1, lot_size=10_000_000, min_notional=100,
            maker_fee_bps=-1, taker_fee_bps=5,
            settle_mode="BATCH_NET_HTLC", batch_net_eligible=True,
            index_sources=("PYTH", "CLOB", "AMM"),
            pyth_lazer_id=343, display_currency="JPY", feed_tier="PYTH_PEGGED",
        ),
        Instrument(
            symbol="USD-CNY", kind="SPOT", base_asset="USD", quote_asset="CNY",
            collateral_asset="CNY", payoff="SPOT", contract_multiplier=1,
            tick_size=10, lot_size=10_000_000, min_notional=1_000,
            maker_fee_bps=-1, taker_fee_bps=5,
            settle_mode="BATCH_NET_HTLC", batch_net_eligible=True,
            index_sources=("PYTH", "CLOB", "AMM"),
            pyth_lazer_id=340, display_currency="CNY", feed_tier="PYTH_PEGGED",
        ),
        Instrument(
            symbol="QWEN-USD", kind="SPOT", base_asset="QWEN", quote_asset="USD",
            collateral_asset="USD", payoff="SPOT", contract_multiplier=1,
            tick_size=1, lot_size=1_000_000, min_notional=100,
            maker_fee_bps=-1, taker_fee_bps=5,
            settle_mode="BATCH_NET_HTLC", batch_net_eligible=True,
            index_sources=("AMM", "CLOB"),
            display_currency="USD", feed_tier="PERMISSIONLESS_FORK",
        ),
        # ---- Linear Sovereign-USD-Margined 50x-100x Perpetuals (100% real L1 USD collateral) ----
        Instrument(
            symbol="XAU-USD-LPERP", kind="PERP", base_asset="XAU", quote_asset="USD",
            collateral_asset="USD", payoff="LINEAR", contract_multiplier=1,
            tick_size=10, lot_size=1_000_000, min_notional=100,
            maker_fee_bps=-1, taker_fee_bps=5,
            im_bps=200, mm_bps=100, max_leverage_bps=500_000,
            max_position_sats=5_000 * SCALE,
            funding_interval_sec=28800, funding_interest_bps=1, funding_clamp_bps=75,
            settle_mode="PERP_MARGIN", batch_net_eligible=False,
            index_sources=("PYTH", "CLOB"),
            pyth_lazer_id=346, display_currency="USD", feed_tier="PYTH_PEGGED",
        ),
        Instrument(
            symbol="BTC-USD-LPERP", kind="PERP", base_asset="BTC", quote_asset="USD",
            collateral_asset="USD", payoff="LINEAR", contract_multiplier=1,
            tick_size=10, lot_size=100_000, min_notional=100,
            maker_fee_bps=-1, taker_fee_bps=5,
            im_bps=100, mm_bps=50, max_leverage_bps=1_000_000,
            max_position_sats=1_000 * SCALE,
            funding_interval_sec=28800, funding_interest_bps=1, funding_clamp_bps=75,
            settle_mode="PERP_MARGIN", batch_net_eligible=False,
            index_sources=("PYTH", "CLOB"),
            pyth_lazer_id=1, display_currency="USD", feed_tier="PYTH_PEGGED",
        ),
        Instrument(
            symbol="XAG-USD-LPERP", kind="PERP", base_asset="XAG", quote_asset="USD",
            collateral_asset="USD", payoff="LINEAR", contract_multiplier=1,
            tick_size=1, lot_size=10_000_000, min_notional=100,
            maker_fee_bps=-1, taker_fee_bps=5,
            im_bps=250, mm_bps=125, max_leverage_bps=400_000,
            max_position_sats=50_000 * SCALE,
            funding_interval_sec=28800, funding_interest_bps=1, funding_clamp_bps=75,
            settle_mode="PERP_MARGIN", batch_net_eligible=False,
            index_sources=("PYTH", "CLOB"),
            pyth_lazer_id=345, display_currency="USD", feed_tier="PYTH_PEGGED",
        ),
        Instrument(
            symbol="XPT-USD-LPERP", kind="PERP", base_asset="XPT", quote_asset="USD",
            collateral_asset="USD", payoff="LINEAR", contract_multiplier=1,
            tick_size=10, lot_size=1_000_000, min_notional=100,
            maker_fee_bps=-1, taker_fee_bps=5,
            im_bps=250, mm_bps=125, max_leverage_bps=400_000,
            max_position_sats=5_000 * SCALE,
            funding_interval_sec=28800, funding_interest_bps=1, funding_clamp_bps=75,
            settle_mode="PERP_MARGIN", batch_net_eligible=False,
            index_sources=("PYTH", "CLOB"),
            pyth_lazer_id=347, display_currency="USD", feed_tier="PYTH_PEGGED",
        ),
        Instrument(
            symbol="XPD-USD-LPERP", kind="PERP", base_asset="XPD", quote_asset="USD",
            collateral_asset="USD", payoff="LINEAR", contract_multiplier=1,
            tick_size=10, lot_size=1_000_000, min_notional=100,
            maker_fee_bps=-1, taker_fee_bps=5,
            im_bps=300, mm_bps=150, max_leverage_bps=333_333,
            max_position_sats=5_000 * SCALE,
            funding_interval_sec=28800, funding_interest_bps=1, funding_clamp_bps=75,
            settle_mode="PERP_MARGIN", batch_net_eligible=False,
            index_sources=("PYTH", "CLOB"),
            pyth_lazer_id=348, display_currency="USD", feed_tier="PYTH_PEGGED",
        ),
        Instrument(
            symbol="XCU-USD-LPERP", kind="PERP", base_asset="XCU", quote_asset="USD",
            collateral_asset="USD", payoff="LINEAR", contract_multiplier=1,
            tick_size=10, lot_size=10_000_000, min_notional=1_000,
            maker_fee_bps=-1, taker_fee_bps=5,
            im_bps=300, mm_bps=150, max_leverage_bps=333_333,
            max_position_sats=500_000 * SCALE,
            funding_interval_sec=28800, funding_interest_bps=1, funding_clamp_bps=75,
            settle_mode="PERP_MARGIN", batch_net_eligible=False,
            index_sources=("PYTH", "CLOB"),
            display_currency="USD", feed_tier="PYTH_PEGGED",
        ),
    ]


# ------------------------------------------------------------------ Custody, Exit & Schema Documents
CUSTODY_AND_EXIT_SPEC: dict = {
    "version": "1.0",
    "model": "HYBRID_HTLC_SPOT_AND_MARGIN_VAULT_PERPS",
    "ledger_buckets": {
        "spendable": "Unencumbered balance available for new orders or immediate withdrawal.",
        "reserved_orders": "Atomically locked by active resting CLOB orders; released strictly on cancel/fill remainder.",
        "reserved_margin": "Initial margin backing open linear perp positions.",
        "pending_settlement": "Matched spot base/quote awaiting L1 HTLC confirmation and preimage reveal.",
        "pending_withdrawal": "Signed exit requests queued for L1 broadcast; excluded from spendable and order margin.",
        "credit_total": "Exact sum: spendable + reserved_orders + reserved_margin + pending_settlement + pending_withdrawal.",
    },
    "spot_settlement": {
        "individual_path": "Bilateral P2WSH / P2SH-FORKID Atomic HTLC (OP_SHA256 + OP_CHECKLOCKTIMEVERIFY). Both locks are verified on-chain (asset, recipient script/address, amount, shared hashlock H, confirmations >= finality_confs, refund timelocks T_A > T_B) before preimage reveal.",
        "batch_netting_path": "Eligible P2WSH & P2SH-FORKID pairs (QWEN-BTC, BCH-BTC, FB-BTC, DGB-BTC, LANT-QWEN) may net multilateral matched fills over an epoch window into net bilateral HTLC legs; if any batch leg stalls or reorgs, the batch falls back to per-trade HTLC recovery.",
        "finality_conditions": {k: {"finality_confs": v["finality_confs"], "reorg_depth_watch": v["reorg_depth_watch"], "htlc_tier": v["htlc_tier"]} for k, v in CANONICAL_ASSETS.items()},
        "unavailability_recovery": "If counterparty or venue goes offline after Lock A, taker reclaims 100% of UTXO unilaterally on L1 via the OP_ELSE CLTV refund branch once chain time >= T_A.",
    },
    "perp_collateral": {
        "custody": "Venue-escrowed L1 collateral vault with BIP340-signed deposit receipts, deterministic WAL event log, and real-time balance proofs.",
        "authorization": "Orders, cancels, amends, and withdrawals require valid BIP340 Schnorr signatures from the account's registered x-only pubkey or scoped sub-key.",
        "venue_exit_and_halt_policy": "During an index outage or venue halt, instruments switch to HALTED or SETTLE_ONLY (new risk-increasing orders rejected, reduce-only closes permitted at last verified mark). If an instrument is permanently retired, open perp positions settle at the final verified index price and remaining spendable collateral exits to the account's signed L1 payout address.",
        "shortfall_policy": "Liquidation closes positions against the CLOB up to bankruptcy price -> any residual deficit draws from the segregated Insurance Fund -> if Insurance Fund is depleted, deterministic Auto-Deleveraging (ADL) closes opposing positions ranked by unrealized profit ratio * effective leverage.",
    },
}


EXCHANGE_API_SPEC: dict = {
    "version": "1.0",
    "benchmark": "Classic BitMEX bot-facing ergonomics (fixed-point integer sats, BIP340 auth, sequenced L2/private WS, dead-man switch, idempotent clOrdID)",
    "auth": {
        "scheme": "BIP340-Schnorr",
        "headers": {
            "X-API-KEY": "64-hex BIP340 x-only pubkey (account or registered sub-key)",
            "X-API-EXPIRES": "Unix timestamp in seconds; rejected if < now - 5s or > now + 300s",
            "X-API-NONCE": "Monotonic or unique string per key within expiry window (replay-rejected)",
            "X-API-SIGNATURE": "128-hex BIP340 Schnorr signature over: METHOD\\nPATH_WITH_QUERY\\nEXPIRES\\nNONCE\\nSHA256_HEX(BODY)",
        },
        "scopes": ["READ", "TRADE", "WITHDRAW", "ADMIN"],
    },
    "rate_limits": {
        "public_rest": {"requests_per_sec": 50, "burst": 100},
        "private_rest": {"requests_per_sec": 30, "burst": 60},
        "orders_per_sec": {"sustained": 25, "burst": 100},
        "ws_subscriptions_per_conn": 50,
    },
    "error_codes": [
        ERR_AUTH_MISSING, ERR_AUTH_INVALID, ERR_AUTH_EXPIRED, ERR_NONCE_REPLAY,
        ERR_SCOPE_DENIED, ERR_RATE_LIMITED, ERR_STALE_FENCE, ERR_UNKNOWN_INSTRUMENT,
        ERR_INSTRUMENT_HALTED, ERR_INSTRUMENT_POST_ONLY, ERR_INSTRUMENT_SETTLE_ONLY,
        ERR_INVALID_SIDE, ERR_INVALID_ORDER_TYPE, ERR_INVALID_TIF, ERR_INVALID_FLAGS,
        ERR_INVALID_PRICE, ERR_INVALID_QTY, ERR_MIN_NOTIONAL, ERR_POST_ONLY_WOULD_CROSS,
        ERR_FOK_UNFILLABLE, ERR_REDUCE_ONLY_SPOT, ERR_REDUCE_ONLY_REJECT,
        ERR_INSUFFICIENT_BALANCE, ERR_MAX_POSITION_EXCEEDED, ERR_CLORDID_CONFLICT,
        ERR_ORDER_NOT_FOUND, ERR_ORDER_NOT_OPEN, ERR_INVALID_AMEND, ERR_INDEX_OUTAGE,
        ERR_SETTLEMENT_NOT_FOUND, ERR_SETTLEMENT_INVALID_STATE, ERR_LOCK_VERIFY_FAILED,
        ERR_REFUND_LOCKED, ERR_DUPLICATE_DEPOSIT,
    ],
    "rest_endpoints": {
        "GET /api/v1/instruments": "Instrument specs, fixed-point ticks/lots, fees, states.",
        "GET /api/v1/orderbook?symbol=SYM&depth=25": "Sequenced L2 snapshot (seq, bids, asks).",
        "GET /api/v1/trades?symbol=SYM&cursor=0&limit=100": "Recent trades with cursor.",
        "GET /api/v1/index?symbol=SYM": "Distinct last, spot index, liquidation mark, funding rate & source health.",
        "GET /api/v1/events?cursor=0&limit=200&symbol=SYM": "Sequenced event log for reconnect & gap recovery.",
        "GET /api/v1/oracle": "Live Pyth Pro Ed25519 + multi-venue USD/BTC spot index and 3-feed architecture status.",
        "POST /api/v1/oracle/verify": "Verify raw hex Pyth Pro (pyth-pro-ed25519-v1) binary proof offline against consensus rules.",
        "GET /api/v1/exchange/custody": "Explicit custody, collateral buckets, HTLC finality & exit policy.",
        "GET /api/v1/exchange/schemas": "This API, schema, auth, rate-limit, and error-code contract.",
        "GET /api/v1/account": "[AUTH:READ] Balances (6 buckets), open orders, positions, settlements, fills.",
        "GET /api/v1/orders": "[AUTH:READ] Account open orders (optional symbol filter).",
        "GET /api/v1/positions": "[AUTH:READ] Account perp positions, margin, entry, mark, uPnL.",
        "GET /api/v1/fills": "[AUTH:READ] Account recent fills.",
        "GET /api/v1/settlements": "[AUTH:READ] Account cross-chain spot HTLC & batch settlements.",
        "POST /api/v1/orders": "[AUTH:TRADE] Place order (idempotent by client_order_id).",
        "POST /api/v1/orders/amend": "[AUTH:TRADE] Amend qty/price (qty decrease preserves queue priority).",
        "POST /api/v1/orders/cancel": "[AUTH:TRADE] Cancel single order_id/client_order_id or batch order_ids.",
        "POST /api/v1/orders/cancel_all": "[AUTH:TRADE] Cancel all open orders for account (optional symbol filter).",
        "POST /api/v1/orders/deadman": "[AUTH:TRADE] Arm/renew/disarm server-side dead-man switch (timeout_ms).",
        "POST /api/v1/settlement/update": "[AUTH:TRADE] Advance/verify/reorg/refund/dispute spot settlement.",
    },
    "ws_endpoints": {
        "GET /ws/v1/public": "RFC 6455 WS: subscribe {op:'subscribe', channels:['l2:SYM','trades:SYM','index:SYM','status']}. Emits sequenced snapshots + deltas.",
        "GET /ws/v1/private": "RFC 6455 WS: authenticate {op:'auth', api_key, expires, nonce, signature, since_seq}. Emits acks, rejects, fills, cancels, balances, positions, settlement states.",
    },
    "order_request_schema": {
        "symbol": "string (e.g. 'QWEN-BTC' or 'QWEN-BTC-PERP')",
        "side": "'BUY' | 'SELL'",
        "order_type": "'LIMIT' | 'MARKETABLE_LIMIT'",
        "tif": "'GTC' | 'IOC' | 'FOK'",
        "price_sats": "int > 0, multiple of tick_size",
        "qty_sats": "int > 0, multiple of lot_size",
        "client_order_id": "string (required for idempotency, 1..64 chars)",
        "post_only": "bool (default false; incompatible with IOC/FOK)",
        "reduce_only": "bool (default false; PERP only)",
        "stp": "'CANCEL_NEWEST' | 'CANCEL_OLDEST' | 'CANCEL_BOTH' | 'NONE' (default 'CANCEL_NEWEST')",
    },
}
