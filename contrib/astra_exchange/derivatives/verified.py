"""Optional bridge from pinned oracle proof bytes to the risk book. No HTTP, no fetching."""
from importlib import import_module
from .risk import MAX,digest,num,require

def apply_verified_price(engine, *, registry, height, round_us, proofs, ts,
                         expected_registry_hash, impact=None, expiry=False):
    """Registry/expected hash are trusted chain context, never supplied by a trader.
    Server-local validated impact input is optional. Missing impact means neutral basis.
    Matches the contract's exact reference identifier (no substitution by an own-coin print).
    """
    base=__package__.rpartition(".")[0]
    oracle=import_module((base+"." if base else "")+"oracle")
    cfg=engine.contract
    num(ts,"ts");num(round_us,"round_us",1)
    require(round_us<=ts*1_000_000, "unavailable future round")
    if expiry:require(cfg.kind=="dated" and round_us==cfg.expiry*1_000_000,"wrong expiry round")
    q=oracle.quote_btc(registry,height=height,round_us=round_us,proofs=proofs,asset=cfg.reference)
    require(q["registry_hash"]==expected_registry_hash and q["asset"]==cfg.reference and q["quote"]=="BTC","unapproved price route")
    require(q["proof_hashes"] and 0<q["low_sats"]<=q["sats"]<=q["high_sats"]<=MAX,"unusable BTC interval")
    # Oldest eligible signed source update, not API fetch/relay time.
    update={"reference":cfg.reference, "index":q["sats"], "published":q["oldest_us"]//1_000_000,
            "proof_id":digest(q)}
    if expiry:update.update(round=cfg.expiry)
    else:update.update(impact=q["sats"] if impact is None else num(impact,"impact",1))
    op="expire" if expiry else "index"
    receipt=engine.apply({"id":f"{op}-{digest([ts,update])}","op":op,"ts":ts,**update})
    return {"receipt":receipt,"verified_quote":q}
