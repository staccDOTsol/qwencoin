"""Version 1 FUN launch and treasury state machine. Synthetic regtest venue only."""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections.abc import Mapping
from contextlib import contextmanager
from fractions import Fraction as F

MAX = 2**63-1
BPS = 10_000
CLAIMS = {
    "physical_redemption":"Declared right against a named off-chain issuer. No custody or delivery is proven here.",
    "collateral_tracker":"Synthetic tracker. Collateral is distinct from the referenced underlying.",
    "elastic_treasury":"No right to redeem at target. Sales build a BTC reserve; buybacks stop when it is exhausted.",
    "index_only":"Reference value only. No underlying, collateral, or redemption claim."
}
class FunError(ValueError): pass

def fail(msg): raise FunError(msg)
def integer(x,lo=0,hi=MAX):
    if type(x) is not int or not lo<=x<=hi: fail("integer out of range")
    return x

def ident(x):
    if type(x) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,95}",x): fail("invalid identifier")
    return x

def keys(d,fields):
    if not isinstance(d,dict) or set(d)!=set(fields.split()): fail("unexpected or missing fields: "+fields)

def encode(x): return json.dumps(x,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False)
def h(x): return hashlib.sha256(encode(x).encode()).hexdigest()
def hashid(x):
    if type(x) is not str or not re.fullmatch("[0-9a-f]{64}",x): fail("expected 32-byte lowercase hex digest")
    return x
def ceil(q): return -(-q.numerator//q.denominator)
def floor(q): return q.numerator//q.denominator
def rat(a,b): return F(integer(a,1),integer(b,1))
def safe_store(x): return integer(x)
def reg_for(refs): return h(["FUN-SYNTHETIC-REGISTRY-v1",sorted(refs)])
def clean_manifest(m,registry):
    keys(m,"version network kind origin symbol decimals authority governance supply reference policy claim mining")
    if m["version"]!=1 or type(m["version"]) is not int or m["network"]!="regtest": fail("regtest manifest v1 only")
    if m["kind"] not in ("utxo_asset","derived_chain"): fail("unknown launch kind")
    origin=m["origin"]; keys(origin,"chain_id genesis commitment")
    ident(origin["chain_id"]);hashid(origin["genesis"]); hashid(origin["commitment"])
    if not re.fullmatch("[A-Z][A-Z0-9]{1,11}",m["symbol"]): fail("bad symbol")
    for field in ("authority","governance"): ident(m[field])
    mine=m["mining"];keys(mine,"algorithm subsidy_units fee_asset")
    ident(mine["algorithm"]); integer(mine["subsidy_units"]); ident(mine["fee_asset"])
    if m["kind"]=="utxo_asset" and (mine["algorithm"]!="host" or mine["subsidy_units"]):fail("host rules required")
    integer(m["decimals"],0,12)
    supply=m["supply"]; keys(supply,"genesis_units cap_units")
    integer(supply["genesis_units"],0,integer(supply["cap_units"],1))
    claim=m["claim"]; keys(claim,"type provider terms_digest")
    if claim["type"] not in CLAIMS: fail("unknown claim")
    ident(claim["provider"]); hashid(claim["terms_digest"])
    ref=m["reference"];keys(ref,"registry_hash formula terms ratio_anchor_sats max_skew_us max_age_us max_width_bps")
    rh=hashid(ref["registry_hash"])
    if registry.get("hash")!=rh: fail("unknown registry commitment")
    integer(ref["max_skew_us"],0,86_400_000_000);integer(ref["max_age_us"],1,86_400_000_000);integer(ref["max_width_bps"],0,5000)
    terms=ref["terms"]; form=ref["formula"]
    if form not in ("single","basket","spread","ratio") or type(terms) is not list or not 1<=len(terms)<=12: fail("invalid reference formula")
    if (form=="single" and len(terms)!=1) or (form in ("spread","ratio") and len(terms)!=2): fail("wrong arity")
    seen=set()
    for t in terms:
        keys(t,"asset numerator denominator")
        asset=ident(t["asset"])
        if asset in seen or asset not in registry["assets"]: fail("unknown/duplicate reference")
        seen.add(asset);r=rat(t["numerator"],t["denominator"])
        if r.numerator!=t["numerator"] or r.denominator!=t["denominator"]:fail("weights must be reduced fractions")
    if form=="basket" and [t["asset"] for t in terms]!=sorted(seen):fail("basket terms must be sorted")
    integer(ref["ratio_anchor_sats"],1 if form=="ratio" else 0,MAX if form=="ratio" else 0)
    pol=m["policy"];keys(pol,"band_bps max_slippage_bps max_units_per_action max_sats_per_action cooldown_blocks allowed_venues")
    integer(pol["band_bps"],1,5000);integer(pol["max_slippage_bps"],0,4999);integer(pol["max_units_per_action"],1);integer(pol["max_sats_per_action"],1);integer(pol["cooldown_blocks"],1)
    venues=pol["allowed_venues"]
    if type(venues) is not list or not 1<=len(venues)<=32 or [ident(x) for x in venues]!=sorted(set(venues)): fail("must list sorted, unique exact venue IDs")
    return json.loads(encode(m))

class SyntheticRoundReader:
    """Explicit unit-test boundary. No publisher signatures, no production access."""
    def __init__(self,values,registry_hash):
        self.values=values;self.registry_hash=registry_hash
    def __call__(self,asset,height,round_us):
        q=self.values.get(asset)
        if q is None:fail("reference not available")
        q=rat(q,100_000_000) # synthetic input sats per whole reference unit
        return dict(asset=asset,quote="BTC",numerator=q.numerator,denominator=q.denominator,
                    sats=floor(q*100_000_000),low_sats=floor(q*100_000_000),high_sats=ceil(q*100_000_000),
                    registry_hash=self.registry_hash,round_us=round_us,height=height,
                    proof_hashes=[h(["TEST-NOT-A-PRICE-PROOF",asset,height,round_us,q.numerator,q.denominator])],
                    path=["synthetic"],oldest_us=round_us,newest_us=round_us)

class LaunchBook:
    """Server-owned writer. Do not expose venue setup, minting, reader or block clock to clients."""
    def __init__(self,db_path,registry,read_round=None):
        self.registry={"hash":hashid(registry["hash"]),"assets":frozenset(ident(a) for a in registry["assets"])}
        self.read_round=read_round
        self.db=sqlite3.connect(db_path,isolation_level=None,timeout=10)
        self.db.row_factory=sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS fun_assets(id TEXT PRIMARY KEY,manifest TEXT NOT NULL,supply INTEGER NOT NULL,issuer INTEGER NOT NULL,reserve INTEGER NOT NULL,last_height INTEGER NOT NULL,last_round INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS fun_venues(asset TEXT NOT NULL REFERENCES fun_assets(id),id TEXT NOT NULL,kind TEXT NOT NULL,units INTEGER NOT NULL,sats INTEGER NOT NULL,fee INTEGER NOT NULL,bid INTEGER NOT NULL,ask INTEGER NOT NULL,expiry INTEGER NOT NULL,PRIMARY KEY(asset,id));
        CREATE TABLE IF NOT EXISTS fun_activations(asset TEXT PRIMARY KEY REFERENCES fun_assets(id),reference TEXT NOT NULL,commitment TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS fun_events(seq INTEGER PRIMARY KEY, asset TEXT NOT NULL REFERENCES fun_assets(id), request TEXT NOT NULL,digest TEXT NOT NULL,body TEXT NOT NULL, UNIQUE(asset,request));
        """)
    @contextmanager
    def tx(self):
        self.db.execute("BEGIN IMMEDIATE")
        try: yield
        except BaseException:self.db.rollback();raise
        else:self.db.commit()
    def close(self):self.db.close()
    def _row(self,id):
        row=self.db.execute("SELECT * FROM fun_assets WHERE id=?",(id,)).fetchone()
        if row is None:fail("unknown asset")
        return row
    def launch(self,manifest):
        m=clean_manifest(manifest,self.registry); aid="fun1:"+h(["FUN-LAUNCH-v1",m])
        n=m["supply"]["genesis_units"]
        with self.tx():
            self.db.execute("INSERT OR IGNORE INTO fun_assets VALUES(?,?,?,?,?,?,?)",(aid,encode(m),n,n,0,-1,-1))
        return self.asset(aid)
    def launch_verified(self,manifest,round_us,height):
        """Register+activate in one transaction; reject/roll back the entire launch on invalid evidence."""
        m=clean_manifest(manifest,self.registry); aid="fun1:"+h(["FUN-LAUNCH-v1",m])
        n=m["supply"]["genesis_units"]
        with self.tx():
            self.db.execute("INSERT OR IGNORE INTO fun_assets VALUES(?,?,?,?,?,?,?)",(aid,encode(m),n,n,0,-1,-1))
            activated=self.db.execute("SELECT reference FROM fun_activations WHERE asset=?",(aid,)).fetchone()
            if activated is None:
                r=self.reference(aid,round_us,height)
                commitment=h(["FUN-ACTIVATION-v1",aid,r])
                self.db.execute("INSERT INTO fun_activations VALUES(?,?,?)",(aid,encode(r),commitment))
            return self.asset(aid)
    def native_anchor_plan(self,asset_id):
        """Unsigned native launch/host commitment, never broadcast. Not proof of node enforcement."""
        a=self.asset(asset_id);m=a["manifest"]
        if a["activation"] is None:fail("verified launch required")
        if m["kind"]=="derived_chain" and (len(m["symbol"])>10 or m["symbol"] in ("BTC","QWEN")):fail("incompatible native ticker")
        marker=b"FUN1"+bytes.fromhex(a["activation"]["commitment"])
        return {"kind":m["kind"],"ticker":m["symbol"],"state":"unsigned_plan_only","requires_consensus_adapter":True,
                "manifest_id":asset_id,"origin":m["origin"],"activation_commitment":a["activation"]["commitment"],
                "host_op_return_script_hex":(b"\x6a"+bytes([len(marker)])+marker).hex(),
                "native_launch_metadata":{"description":"FUN1 reference commitment "+a["activation"]["commitment"]}}
    def asset(self,asset_id):
        d=dict(self._row(asset_id));d["manifest"]=json.loads(d["manifest"]);m=d["manifest"]
        d["claim_description"]=CLAIMS[m["claim"]["type"]];d["network"]="regtest"
        act=self.db.execute("SELECT * FROM fun_activations WHERE asset=?",(asset_id,)).fetchone()
        d["activation"]={"reference":json.loads(act["reference"]),"commitment":act["commitment"]} if act else None
        d["issuance_state"]="reference_activated_locally" if act else "local_manifest_registered";d["independent_chain_running"]=False
        return d
    def assets(self):return [self.asset(r[0]) for r in self.db.execute("SELECT id FROM fun_assets ORDER BY id")]
    def events(self,id):return [json.loads(r[0]) for r in self.db.execute("SELECT body FROM fun_events WHERE asset=? ORDER BY seq",(id,))]
    def venues(self,id):return [dict(v) for v in self.db.execute("SELECT * FROM fun_venues WHERE asset=? ORDER BY id",(id,))]
    def seed_venue(self,id,venue,*,kind,units,sats,fee_bps=30,bid=0,ask=0,expiry_height=MAX):
        """Privileged fixture/settlement-adapter input. Transfer issuer units; introduce declared synthetic BTC."""
        with self.tx():
            a=self.asset(id);m=a["manifest"];units=integer(units,0,a["issuer"]);sats=integer(sats)
            if ident(venue) not in m["policy"]["allowed_venues"]:fail("unapproved venue")
            integer(expiry_height)
            if kind=="amm":
                if not units or not sats or bid or ask:fail("invalid AMM reserves")
                integer(fee_bps,0,1000)
            elif kind=="otc":
                integer(bid,1);integer(ask,bid)
                if fee_bps: fail("OTC quotes already net; use fee_bps=0")
            else:fail("unsupported venue")
            self.db.execute("INSERT INTO fun_venues VALUES(?,?,?,?,?,?,?,?,?)",(id,venue,kind,units,sats,fee_bps,bid,ask,expiry_height))
            self.db.execute("UPDATE fun_assets SET issuer=issuer-? WHERE id=?",(units,id))

    def reference(self,asset_id,round_us,height):
        m=self.asset(asset_id)["manifest"];r=m["reference"]
        integer(round_us);integer(height)
        if self.read_round is None:fail("verified round reader not configured")
        parts=[];evidence=[];timestamps=[]
        for t in r["terms"]:
            a=t["asset"];v=self.read_round(a,height,round_us)
            if not isinstance(v,Mapping) or v.get("quote")!="BTC" or v.get("asset")!=a or v.get("registry_hash")!=r["registry_hash"] or v.get("height")!=height or v.get("round_us")!=round_us:fail("round context mismatch")
            lo=integer(v["low_sats"]);hi=integer(v["high_sats"],max(1,lo));old=integer(v["oldest_us"]);new=integer(v["newest_us"],old,round_us)
            if round_us-old>r["max_age_us"]:fail("stale reference")
            if not v.get("proof_hashes") or any(hashid(x)!=x for x in v["proof_hashes"]):fail("missing proof references")
            # Oracle can emit large composite fractions. Bound comparison intermediates explicitly.
            p=F(integer(v["numerator"],1,2**384-1),integer(v["denominator"],1,2**384-1))*100_000_000
            if not lo<=p<=hi:fail("bad reference interval")
            w=rat(t["numerator"],t["denominator"]);parts.append((p*w,F(lo)*w,F(hi)*w))
            evidence.append({"asset":a,"oldest_us":old,"newest_us":new,"path":v["path"],"proof_hashes":v["proof_hashes"]})
            timestamps.extend([old,new])
        if max(timestamps)-min(timestamps)>r["max_skew_us"]:fail("reference skew")
        form=r["formula"]
        if form in ("single","basket"):p,lo,hi=(sum(x[i] for x in parts) for i in range(3))
        elif form=="spread":a,b=parts;p,lo,hi=a[0]-b[0],a[1]-b[2],a[2]-b[1]
        else:
            a,b=parts
            if b[1]==0:fail("ratio crosses zero")
            scale=r["ratio_anchor_sats"];p,lo,hi=scale*a[0]/b[0],scale*a[1]/b[2],scale*a[2]/b[1]
        if lo<=0 or hi>MAX or (hi-lo)*BPS>p*r["max_width_bps"]:fail("uncertain or nonpositive target")
        return {"asset_id":asset_id,"round_us":round_us,"height":height,"registry_hash":r["registry_hash"],"quote":"sat/whole_unit","sats":floor(p),"numerator":p.numerator,"denominator":p.denominator,"low_sats":floor(lo),"high_sats":ceil(hi),"legs":evidence}
    def rebalance(self,asset_id,round_us,height,venue_id,max_units,request_id=None):
        """Execute at most one local atomic mint/sale or buy/burn. Caller supplies ceiling, never price."""
        ident(venue_id);integer(max_units,1);integer(height);integer(round_us)
        params=[asset_id,round_us,height,venue_id,max_units];digest=h(["FUN-CONTROL-v1",params])
        request=digest if request_id is None else ident(request_id)
        with self.tx():
            existing=self.db.execute("SELECT digest,body FROM fun_events WHERE asset=? AND request=?",(asset_id,request)).fetchone()
            if existing:
                if existing[0]!=digest:fail("idempotency conflict")
                return json.loads(existing[1])
            a=self.asset(asset_id);m=a["manifest"]; pol=m["policy"]
            if m["claim"]["type"]!="elastic_treasury":fail("no elastic issuance authority for this claim")
            if venue_id not in pol["allowed_venues"]:fail("ineligible venue")
            if a["last_height"]>=0 and height-a["last_height"]<pol["cooldown_blocks"]:fail("cooldown or old height")
            if a["last_round"]>=round_us:fail("round already consumed or older")
            ref=self.reference(asset_id,round_us,height); S=10**m["decimals"]
            lower=F(ref["low_sats"]*(BPS-pol["band_bps"]),BPS);upper=F(ref["high_sats"]*(BPS+pol["band_bps"]),BPS)
            row=self.db.execute("SELECT * FROM fun_venues WHERE asset=? AND id=?",(asset_id,venue_id)).fetchone()
            if row is None:fail("venue has no executable inventory")
            v=dict(row);x=v["units"];y=v["sats"];fee=BPS-v["fee"]
            if height>v["expiry"]:fail("expired venue quote")
            amm=v["kind"]=="amm"
            if amm:bid=F(y*S*fee,x*BPS);ask=F(y*S*BPS,x*fee)
            else:bid,ask=F(v["bid"]),F(v["ask"])
            if bid>upper:sell=True
            elif ask<lower:sell=False
            else:fail("inside band or no executable side")
            cap=min(max_units,pol["max_units_per_action"])
            cap=min(cap,(m["supply"]["cap_units"]-a["supply"] if sell else min(x-int(amm),a["supply"])))
            if amm and sell:cap=min(cap,MAX-x)
            if not sell and a["reserve"]==0:fail("reserve exhausted")
            def quote(n):
                if n==0:return 0
                if sell:return y*n*fee//(x*BPS+n*fee) if amm else floor(n*bid/S)
                return ceil(F(y*n*BPS,(x-n)*fee)) if amm else ceil(n*ask/S)
            def reachable(n):
                q=quote(n)
                if amm and n:
                    # Unrounded average is monotone; integer settlement is checked afterwards.
                    raw = F(y*fee*S,x*BPS+n*fee) if sell else F(y*BPS*S,(x-n)*fee)
                    if sell and raw<bid*(BPS-pol["max_slippage_bps"])/BPS:return False
                    if not sell and raw>ask*(BPS+pol["max_slippage_bps"])/BPS:return False
                if sell:
                    if q>min(y,pol["max_sats_per_action"],MAX-a["reserve"]):return False
                    if amm and F((y-q)*S*fee,(x+n)*BPS)<upper:return False
                else:
                    if q>min(a["reserve"],pol["max_sats_per_action"],MAX-y):return False
                    if amm and F((y+q)*S*BPS,(x-n)*fee)>lower:return False
                return True
            low,high=0,max(cap,0)
            while low<high:
                mid=(low+high+1)//2
                if reachable(mid):low=mid
                else:high=mid-1
            n=low
            if n==0:fail("not executable within reserve, depth, band, supply, or risk cap")
            slip=pol["max_slippage_bps"]
            for n in range(low,max(0,low-256),-1):
                q=quote(n); average=F(q*S,n)
                if not q:continue
                if sell and average>=max(upper,bid*(BPS-slip)/BPS):break
                if not sell and average<=min(lower,ask*(BPS+slip)/BPS):break
            else:fail("dust or no lot satisfies rounded slippage and band bounds")
            delta=n if sell else -n
            cash=q if sell else -q
            supply=safe_store(a["supply"]+delta); reserve=safe_store(a["reserve"]+cash)
            units=safe_store(x+delta);sats=safe_store(y-cash)
            if amm and units*sats<x*y:fail("AMM invariant")
            self.db.execute("UPDATE fun_assets SET supply=?,reserve=?,last_height=?,last_round=? WHERE id=?",(supply,reserve,height,round_us,asset_id))
            self.db.execute("UPDATE fun_venues SET units=?,sats=? WHERE asset=? AND id=?",(units,sats,asset_id,venue_id))
            if a["issuer"]+sum(v["units"] for v in self.venues(asset_id))!=supply:fail("supply invariant")
            prev=self.db.execute("SELECT body FROM fun_events WHERE asset=? ORDER BY seq DESC LIMIT 1",(asset_id,)).fetchone()
            event={"asset_id":asset_id,"request":request,"height":height,"round_us":round_us,"venue":venue_id,"mode":"regtest","action":"mint_and_sell" if sell else "buy_and_burn","fill_units":n,"fill_sats":q,"supply_after":supply,"reserve_after_sats":reserve,"reference":ref,"previous":json.loads(prev[0])["event_hash"] if prev else None}
            event["event_hash"]=h(["FUN-TREASURY-RECEIPT-v1",event])
            self.db.execute("INSERT INTO fun_events(asset,request,digest,body) VALUES(?,?,?,?)",(asset_id,request,digest,encode(event)))
            return event

def sample_manifest(registry_hash,*,symbol="GOLDR",formula="single",terms=None):
    """Test inputs only; not injected into the registry or HTTP state on startup."""
    return {"version":1,"network":"regtest","kind":"utxo_asset","origin":{"chain_id":"qwencoin-regtest","genesis":"00"*32,"commitment":"11"*32},
      "symbol":symbol,"decimals":0,"authority":"regtest-fixture-issuer","governance":"immutable-v1","mining":{"algorithm":"host","subsidy_units":0,"fee_asset":"host"},
      "supply":{"genesis_units":1000,"cap_units":2000},"reference":{"registry_hash":registry_hash,"formula":formula,"terms":terms or [{"asset":"XAU/g","numerator":1,"denominator":1}],"ratio_anchor_sats":100_000_000 if formula=="ratio" else 0,"max_age_us":60_000_000,"max_skew_us":5_000_000,"max_width_bps":200},
      "policy":{"band_bps":100,"max_slippage_bps":200,"max_units_per_action":50,"max_sats_per_action":500_000,"cooldown_blocks":2,"allowed_venues":["amm:regtest","otc:regtest"]},
      "claim":{"type":"elastic_treasury","provider":"self","terms_digest":"22"*32}}
