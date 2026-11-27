"""Deterministic isolated BTC-linear risk book. Synthetic/regtest only. No I/O in transitions."""
from __future__ import annotations
import copy
import hashlib
import json
from dataclasses import asdict, dataclass
from typing import Any

BP = 10_000
MAX = 2**63 - 1


class RiskError(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise RiskError(message)


def num(value, name, lo=0, hi=MAX):
    require(type(value) is int and lo <= value <= hi, f"invalid {name}")
    return value


def ident(value, name):
    require(type(value) is str and 0 < len(value) <= 128 and value.isascii()
            and all(c.isalnum() or c in "._:/-" for c in value), f"invalid {name}")
    return value


def ceil_div(x, d):
    return (x + d - 1) // d


def trunc_div(n, d):
    return n // d if n >= 0 else -((-n) // d)


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


def digest(obj):
    return hashlib.sha256(canonical(obj).encode()).hexdigest()


@dataclass(frozen=True)
class Contract:
    symbol: str
    reference: str                    # canonical, immutable BTC-price recipe identifier
    kind: str = "perpetual"
    expiry: int = 0                   # Unix sec; dated only
    units_per_lot: int = 1            # integer units defined by reference
    initial_bps: int = 1000
    maintenance_bps: int = 500
    fee_bps: int = 0                   # each side; ceil to whole satoshi
    max_basis_bps: int = 100          # clamp observed impact/index basis for mark
    max_funding_bps: int = 50         # per interval, not annualized
    max_execution_bps: int = 200      # normal and liquidation fill collar
    max_price_age: int = 90
    funding_interval: int = 3600
    funding_grace: int = 60
    max_position: int = 1_000_000
    expiry_window: int = 60           # expiry index published in [expiry-window,expiry]

    def __post_init__(self):
        ident(self.symbol, "symbol"); ident(self.reference, "reference")
        require(self.kind in ("perpetual", "dated"), "invalid kind")
        num(self.expiry, "expiry"); require((self.kind == "dated") == bool(self.expiry), "expiry/kind")
        for k in ("units_per_lot", "max_price_age", "funding_interval", "max_position"):
            num(getattr(self, k), k, 1)
        for k in ("initial_bps", "maintenance_bps", "fee_bps", "max_basis_bps", "max_funding_bps", "max_execution_bps"):
            num(getattr(self, k), k, 0, BP-1)
        require(0 < self.maintenance_bps < self.initial_bps, "invalid margin tiers")
        num(self.funding_grace, "funding_grace", 0, min(self.funding_interval-1,self.max_price_age))
        num(self.expiry_window, "expiry_window", 0, self.max_price_age)


# Fields metadata is shared by the HTTP adapter, journal reader and CLI.
_FIELDS = {
    "credit": ("account sats", ""), "insurance_credit": ("sats", ""),
    "index": ("reference proof_id index impact published", ""),
    "reserve": ("order account side qty price", "reduce_only"),
    "cancel": ("order account", ""),
    "place": ("order account side qty price","reduce_only post_only tif"),
    "amend": ("order account","qty price post_only"),
    "cancel_all": ("account",""),
    "fill": ("buyer seller qty price", "buy_order sell_order buy_reduce_only sell_reduce_only"),
    "funding": ("boundary", ""), "skip_funding": ("boundary", ""),
    "liquidate": ("account", ""),
    "expire": ("reference proof_id index published round", ""),
}
SCHEMA = {k: {"required": ["id", "op", "ts", *v[0].split()], "optional": v[1].split()}
          for k,v in _FIELDS.items()}


class RiskEngine:
    """One instrument and one isolated margin pool; caller serializes commands."""
    def __init__(self, contract: Contract, start: int = 0):
        self.contract = contract
        self.start = num(start, "start")
        require(contract.kind != "dated" or contract.expiry > start, "expired at genesis")
        self.ts = start
        self.next_funding = (start // contract.funding_interval + 1) * contract.funding_interval
        self.accounts = {}      # {id: balance, FIFO signed [qty,entry] lots, realized/funding}
        self.orders = {}
        self.used_orders = set()
        self.insurance = self.total_credits = 0
        self.index = self.mark = self.last = None
        self.published = self.proof_id = self.impact = None
        self.expired = False
        self.events = []
        self._seen = {}

    def _acct(self, who):
        who = ident(who, "account")
        require(who in self.accounts, "unknown account")
        return self.accounts[who]

    def _side(self, s):
        require(s in ("buy", "sell"), "invalid side")
        return 1 if s == "buy" else -1

    def _bool(self, v):
        require(type(v) is bool, "invalid boolean")
        return v

    def pos(self, who):
        return sum(q for q, _ in self._acct(who)["lots"])

    def _notional(self, qty, px):
        return qty * px * self.contract.units_per_lot

    def unrealized(self, who):
        return sum(self._notional(q, self.mark - p) for q,p in self._acct(who)["lots"]) if self.mark is not None else 0

    def equity(self, who):
        return self._acct(who)["balance"] + self.unrealized(who)

    def _fee(self, q, px):
        return ceil_div(self._notional(q, px)*self.contract.fee_bps, BP)

    def _margin(self, q, bps):
        return ceil_div(self._notional(abs(q), self.mark or 0)*bps, BP)

    def _orders_for(self, who):
        return [o for o in self.orders.values() if o["account"] == who]

    def _requirements(self, who):
        p = self.pos(who); mm = self._margin(p, self.contract.maintenance_bps)
        buy = sell = risk = 0
        for o in self._orders_for(who):
            if not o["reduce_only"]:
                if o["side"] == "buy": buy += o["qty"]
                else: sell += o["qty"]
            # Protection against any permitted fill, including partials incurring fee rounding.
            max_px = max(o["price"], ceil_div((self.mark or 0)*(BP+self.contract.max_execution_bps),BP))
            risk += o["qty"] * self._fee(1, max_px)
            adverse = max(0, (o["price"]-(self.mark or 0))*self._side(o["side"]))
            risk += self._notional(o["qty"], adverse)
        worst = max(abs(p), abs(p+buy), abs(p-sell), buy, sell)
        return self._margin(worst,self.contract.initial_bps) + risk, mm, worst

    def _shortfalls(self):
        return sum(max(0,-a["balance"]) for a in self.accounts.values() if a["defaulted"])

    def _fresh(self):
        require(self.published is not None and self.ts - self.published <= self.contract.max_price_age, "stale reference")

    def _open(self):
        require(not self.expired and (self.contract.kind != "dated" or self.ts < self.contract.expiry), "instrument closed")
        self._fresh()
        if self.contract.kind == "perpetual":
            require(self.ts < self.next_funding, "funding boundary pending")

    def _set_price(self, c, expiry=False):
        require(c["reference"] == self.contract.reference, "reference mismatch")
        proof = ident(c["proof_id"], "proof_id")
        p = num(c["index"], "index", 1); pub = num(c["published"], "published", 0, self.ts)
        if expiry:
            require(num(c["round"], "expiry round") == self.contract.expiry, "wrong expiry round")
            require(self.contract.expiry-self.contract.expiry_window <= pub <= self.contract.expiry, "wrong expiry window")
        else:
            if self.contract.kind == "perpetual" and self.ts >= self.next_funding:
                require(pub <= self.next_funding, "funding boundary pending")
            require(self.ts - pub <= self.contract.max_price_age, "stale reference")
            require(self.published is None or pub > self.published, "nonmonotonic observation")
        impact = p if expiry else num(c["impact"], "impact", 1)
        cap = p*self.contract.max_basis_bps//BP
        self.index, self.impact, self.mark = p, impact, p + max(-cap,min(cap,impact-p))
        self.proof_id, self.published = proof,pub

    def _book(self, who, delta, px):
        a=self._acct(who); lots=a["lots"]; pnl=0
        while delta and lots and (delta > 0) != (lots[0][0] > 0):
            q,entry=lots[0]; close=min(abs(delta), abs(q))*(1 if q>0 else -1)
            pnl += self._notional(close, px-entry)
            delta+=close; lots[0][0]-=close
            if not lots[0][0]: lots.pop(0)
        if delta:
            if lots and lots[-1][1] == px: lots[-1][0] += delta
            else: lots.append([delta,px])
        a["realized"]+=pnl; a["balance"]+=pnl
        return pnl

    def _remove_orders(self, who):
        for k in list(self.orders):
            if self.orders[k]["account"] == who: del self.orders[k]

    def _cover(self, who):
        a=self._acct(who); require(not a["lots"], "only flat accounts default")
        deficit=max(0,-a["balance"]); paid=min(deficit,self.insurance)
        self.insurance-=paid; a["balance"]+=paid; a["insurance_received"]+=paid
        a["defaulted"]=a["balance"]<0
        return {"insurance_paid":paid,"uncovered":deficit-paid}

    def _cost(self,who,qty,px):
        f=self._fee(qty,px); self._acct(who)["balance"]-=f; self._acct(who)["fees"]+=f; self.insurance+=f
        return f

    def _price_collar(self,px):
        require(abs(px-self.mark)*BP <= self.mark*self.contract.max_execution_bps,"execution outside mark collar")

    def _admit(self, who, before):
        a = self._acct(who); q = self.pos(who)
        im, _, worst = self._requirements(who)
        require(worst <= self.contract.max_position, "position limit")
        require(not a["defaulted"],"account defaulted")
        smaller = (q == 0 or (q>0)==(before>0)) and abs(q)<abs(before)
        if self._shortfalls(): require(smaller,"uncovered shortfall: increase disabled")
        if self.equity(who) < im:
            require(smaller and not self._orders_for(who) and self.equity(who) >= 0,
                    "insufficient initial margin")

    def _consume(self, who, side, qty,px, order, flag):
        flag=self._bool(flag)
        if order is not None:
            order=ident(order,"order")
            require(order in self.orders, "unknown reservation")
            o=self.orders[order]
            require(o["account"]==who and o["side"]==side and o["qty"]>=qty,"reservation mismatch")
            require((px<=o["price"]) if side=="buy" else (px>=o["price"]), "limit violated")
            flag=flag or o["reduce_only"]; o["qty"]-=qty
            if not o["qty"]: del self.orders[order]
        if flag:
            p=self.pos(who)
            require(p*self._side(side)<0 and qty<=abs(p),"reduce-only would open or flip")

    def _clean_reduce(self,who):
        # Cancel any remaining reduce-only reservations that would now open/flip; FIFO.
        p=self.pos(who); cap=abs(p)
        for k,o in list(self.orders.items()):
            if o["account"]!=who or not o["reduce_only"]: continue
            if p*self._side(o["side"])>=0 or o["qty"]>cap: del self.orders[k]
            else: cap-=o["qty"]

    def apply(self, command: dict[str,Any]):
        require(type(command) is dict,"command object required"); c=copy.deepcopy(command)
        op=c.get("op"); require(type(op) is str and op in SCHEMA, "unknown operation")
        schema=SCHEMA[op]; require(set(schema["required"])<=set(c)<=set(schema["required"]+schema["optional"]), "unexpected or missing fields")
        key=ident(c["id"],"id"); ts=num(c["ts"],"ts"); fingerprint=digest(c)
        if key in self._seen:
            old,res=self._seen[key]; require(old==fingerprint,"idempotency conflict"); return copy.deepcopy(res)
        require(ts>=self.ts, "out-of-order time")
        # Freeze bounded state, not journal history. A rejected transition is wholly unobservable.
        state={k:copy.deepcopy(v) for k,v in self.__dict__.items() if k not in ("events","_seen","contract")}
        try:
            self.ts=ts; detail=self._apply(op,c) or {}; self.assert_invariants()
        except Exception:
            self.__dict__.update(state); raise
        res={"id":key,"seq":len(self.events)+1,"op":op,**detail}
        self.events.append(c); self._seen[key]=(fingerprint,res)
        return copy.deepcopy(res)

    def _apply(self, op,c):
        ct=self.contract
        if op=="credit":
            who=ident(c["account"],"account"); n=num(c["sats"],"sats",1)
            a=self.accounts.setdefault(who, {"balance":0,"lots":[],"fees":0,"funding":0,"realized":0,"insurance_received":0,"defaulted":False})
            a["balance"]+=n; self.total_credits+=n
            if a["defaulted"] and a["balance"]>=0: a["defaulted"]=False
        elif op=="insurance_credit":
            n=num(c["sats"],"sats",1); self.insurance+=n; self.total_credits+=n
            for who in sorted(self.accounts):
                if self.accounts[who]["defaulted"]: self._cover(who)
        elif op=="index":
            require(not self.expired and (ct.kind!="dated" or self.ts<ct.expiry),"instrument closed")
            self._set_price(c)
            return {"index":self.index,"mark":self.mark,"last":self.last}
        elif op=="reserve":
            self._open(); who=c["account"]; a=self._acct(who)
            require(not a["defaulted"],"account defaulted")
            oid=ident(c["order"],"order"); require(oid not in self.used_orders,"reservation id reused")
            side=self._side(c["side"]); qty=num(c["qty"],"qty",1); px=num(c["price"],"price",1)
            reduce=self._bool(c.get("reduce_only",False))
            if self._shortfalls(): require(reduce,"uncovered shortfall: increase disabled")
            if reduce:
                reserved=sum(o["qty"] for o in self._orders_for(who) if o["reduce_only"])
                p=self.pos(who); require(side*p<0 and qty+reserved<=abs(p),"reduce-only overcommitted")
            self.orders[oid]={"account":who,"side":c["side"],"qty":qty,"price":px,"reduce_only":reduce}
            im,_,worst=self._requirements(who)
            require(worst <= ct.max_position,"position limit")
            require(self.equity(who)>=im, "insufficient initial margin"); self.used_orders.add(oid)
        elif op=="place":
            return self._place(c)
        elif op=="amend":
            oid=ident(c["order"],"order"); who=c["account"]; self._acct(who)
            require(oid in self.orders and self.orders[oid]["account"]==who and self.orders[oid].get("booked"),"unknown resting order")
            require("qty" in c or "price" in c,"amend requires price or qty")
            o=self.orders[oid]; qty=num(c.get("qty",o["qty"]),"qty",1,ct.max_position)
            px=num(c.get("price",o["price"]),"price",1)
            post=self._bool(c.get("post_only",False))
            if px==o["price"] and qty<=o["qty"]:
                o["qty"]=qty
                return {"order":oid,"remaining":qty,"fills":[],"priority_retained":True}
            del self.orders[oid]; self.used_orders.remove(oid)
            r=self._place({"account":who,"order":oid,"side":o["side"],"qty":qty,"price":px,"post_only":post,"reduce_only":o["reduce_only"]})
            return {**r,"priority_retained":False}
        elif op=="cancel_all":
            self._acct(c["account"]); n=len(self._orders_for(c["account"])); self._remove_orders(c["account"]); return {"canceled":n}
        elif op=="cancel":
            oid=ident(c["order"],"order"); self._acct(c["account"])
            require(oid in self.orders and self.orders[oid]["account"]==c["account"],"unknown reservation")
            del self.orders[oid]
        elif op=="fill":
            self._open(); buyer=c["buyer"]; seller=c["seller"]; require(buyer!=seller,"self-trade")
            q=num(c["qty"],"qty",1,ct.max_position); px=num(c["price"],"price",1); self._price_collar(px)
            bp,sp=self.pos(buyer),self.pos(seller)
            self._consume(buyer,"buy",q,px,c.get("buy_order"),c.get("buy_reduce_only",False))
            self._consume(seller,"sell",q,px,c.get("sell_order"),c.get("sell_reduce_only",False))
            b=self._book(buyer,q,px); s=self._book(seller,-q,px)
            fees=self._cost(buyer,q,px)+self._cost(seller,q,px); self.last=px
            self._clean_reduce(buyer); self._clean_reduce(seller)
            self._admit(buyer,bp); self._admit(seller,sp)
            return {"qty":q,"price":px,"fees":fees,"buyer_realized":b,"seller_realized":s}
        elif op in ("funding","skip_funding"):
            require(ct.kind=="perpetual", "not perpetual")
            boundary=num(c["boundary"],"boundary")
            require(boundary==self.next_funding and self.ts>=boundary, "wrong funding boundary")
            if op=="skip_funding":
                require(self.ts>boundary+ct.funding_grace,"funding grace active"); per_lot=0
            else:
                require(self.ts<=boundary+ct.funding_grace,"funding grace elapsed"); self._fresh()
                require(self.published<=boundary and boundary-self.published<=ct.max_price_age,"invalid funding snapshot")
                # Bounded premium in sats/lot (equivalent to a clamped mark/index rate); round once per lot.
                cap=self.index*ct.units_per_lot*ct.max_funding_bps//BP
                per_lot=max(-cap,min(cap,(self.mark-self.index)*ct.units_per_lot))
            transfers={}
            for who,a in self.accounts.items():
                d=-self.pos(who)*per_lot
                if d: a["funding"]+=d; a["balance"]+=d; transfers[who]=d
            self.next_funding+=ct.funding_interval
            return {"boundary":boundary,"sats_per_long_lot":per_lot,"transfers":transfers}
        elif op=="liquidate":
            self._open(); who=c["account"]; p=self.pos(who)
            require(p and self.equity(who)<self._margin(p,ct.maintenance_bps),"not liquidatable")
            self._remove_orders(who)
            side="buy" if p>0 else "sell"
            candidates=sorted(((k,o) for k,o in self.orders.items() if o.get("booked") and o["side"]==side),
                              key=lambda kv:((-1 if p>0 else 1)*kv[1]["price"],kv[1]["priority"],kv[0]))
            legs=[]
            for mid, o in candidates:
                left=self.pos(who)
                if not left:break
                if mid not in self.orders:continue
                px=o["price"]; lp=o["account"]; p0=self.pos(lp)
                if (abs(px-self.mark)*BP>self.mark*ct.max_execution_bps
                    or (not o["reduce_only"] and self.equity(lp)<self._requirements(lp)[0])):
                    del self.orders[mid];continue
                sign=1 if p>0 else -1
                n=min(abs(left),o["qty"])
                eq=self.equity(who)
                def restores(k):
                    return eq+self._notional(k*sign,px-self.mark) >= self._margin(abs(left)-k,ct.maintenance_bps)
                if restores(n):
                    lo,hi=1,n
                    while lo<hi:
                        m=(lo+hi)//2
                        if restores(m): hi=m
                        else: lo=m+1
                    n=lo
                q=n*sign
                self._consume(lp,side,abs(q),px,mid,False)
                self._book(who,-q,px);self._book(lp,q,px);self._clean_reduce(lp);self._admit(lp,p0)
                self.last=px;legs.append({"maker":lp,"order":mid,"lots":q,"price":px})
                # Only liquidate as far as needed to restore maintenance, subject to lot granularity.
                residual=self.pos(who)
                if residual and self.equity(who)>=self._margin(residual,ct.maintenance_bps):break
            residual=self.pos(who)
            cover=self._cover(who) if not residual else {"insurance_paid":0,"uncovered":0}
            return {"transferred_lots":p-residual,"remaining_lots":residual,"fills":legs,
                    "status":"flat" if not residual else "partial" if legs else "no-liquidity", **cover}
        elif op=="expire":
            require(ct.kind=="dated" and self.ts>=ct.expiry and not self.expired, "not due for expiry")
            self._set_price(c,True); self.orders.clear(); payouts={}
            for who in sorted(self.accounts):
                q=self.pos(who)
                if q: payouts[who]=self._book(who,-q,self.index)
            self.expired=True
            waterfall={w:self._cover(w) for w in sorted(self.accounts) if self.accounts[w]["balance"]<0}
            return {"settlement_index":self.index,"realized":payouts,"waterfall":waterfall}

    def _place(self,c):
        # A single outer command owns the entire reserve -> match -> event transition.
        # Orders are scoped to one local isolated instrument. No spot inventory is virtualized.
        tif=c.get("tif","GTC"); require(tif in ("GTC","IOC","FOK"),"invalid tif")
        post=self._bool(c.get("post_only",False)); require(not post or tif=="GTC","post-only requires GTC")
        who=c["account"]; oid=ident(c["order"],"order"); side=c["side"]
        self._apply("reserve",c); o=self.orders[oid]; o.update(booked=True,priority=len(self.events)+1)
        asc=side=="buy"; px=o["price"]; reason=None; fills=[]; evicted=[]
        opposite=sorted(((k,m.copy()) for k,m in self.orders.items()
                         if m.get("booked") and m["side"]!=side and (m["price"]<=px if asc else m["price"]>=px)),
                        key=lambda kv:(kv[1]["price"]*(1 if asc else -1),kv[1]["priority"],kv[0]))
        require(not(post and opposite),"post-only would cross")
        for mid, _ in opposite:
            if oid not in self.orders: break
            if mid not in self.orders: continue
            m=self.orders[mid]; mw=m["account"]
            if mw==who: reason="self-trade-prevented"; break
            # Resting order outside this round's collar cannot legitimately trade.
            # Cancel, don't publish a fill at a fictional price.
            if (abs(m["price"]-self.mark)*BP > self.mark*self.contract.max_execution_bps
                or (not m["reduce_only"] and self.equity(mw)<self._requirements(mw)[0])):
                del self.orders[mid]; evicted.append(mid); continue
            q=min(m["qty"],self.orders[oid]["qty"]); fillpx=m["price"]
            buyer,seller,bo,so=(who,mw,oid,mid) if asc else (mw,who,mid,oid)
            detail=self._apply("fill",{"buyer":buyer,"seller":seller,"qty":q,"price":fillpx,
                                       "buy_order":bo,"sell_order":so})
            fills.append({"maker_order":mid,"taker_order":oid,"buyer":buyer,"seller":seller,**detail})
        executed=sum(f["qty"] for f in fills)
        require(tif!="FOK" or executed==c["qty"],"FOK unavailable") # outer transaction rolls back partials
        if oid in self.orders and (tif=="IOC" or reason):
            del self.orders[oid]; reason=reason or "ioc-remainder"
        remain=self.orders.get(oid,{}).get("qty",0)
        return {"order":oid,"fills":fills,"filled_qty":executed,"remaining":remain,
                "canceled_qty":c["qty"]-executed-remain,"reason":reason,"evicted":evicted}

    def book(self):
        def side(which):
            levels={}
            for o in self.orders.values():
                if o.get("booked") and o["side"]==which: levels[o["price"]]=levels.get(o["price"],0)+o["qty"]
            return [[p,levels[p]] for p in sorted(levels,reverse=which=="buy")]
        return {"symbol":self.contract.symbol,"seq":len(self.events),"bids":side("buy"),"asks":side("sell")}

    def assert_invariants(self):
        require(sum(self.pos(w) for w in self.accounts)==0,"open interest imbalance")
        require(self.insurance>=0 and self.insurance + sum(self.equity(w) for w in self.accounts)==self.total_credits,
                "collateral conservation")
        require(sum(a["funding"] for a in self.accounts.values())==0,"funding imbalance")
        for who,a in self.accounts.items():
            p=self.pos(who)
            require(all(q*p>0 and price>0 for q,price in a["lots"]), "malformed lots")
            require(not a["defaulted"] or (p==0 and a["balance"]<0), "invalid deficit")

    def snapshot(self):
        ac={}
        for w,a in sorted(self.accounts.items()):
            im,mm,_=self._requirements(w)
            ac[w]={**copy.deepcopy(a), "position":self.pos(w),"unrealized":self.unrealized(w),
                   "equity":self.equity(w),"initial_and_order_margin":im,"maintenance_margin":mm,
                   "available":max(0,self.equity(w)-im)}
        return {"schema":1,"simulation_only":True,"contract":asdict(self.contract),"genesis_time":self.start,
                "ts":self.ts,"seq":len(self.events),"collateral":"BTC:satoshi","total_credits":self.total_credits,
                "insurance":self.insurance,"uncovered_shortfall":self._shortfalls(),"expired":self.expired,
                "index":self.index,"mark":self.mark,"last":self.last,"impact":self.impact,
                "published":self.published,"proof_id":self.proof_id,"next_funding":self.next_funding if self.contract.kind=="perpetual" else None,
                "accounts":ac,"orders":copy.deepcopy(self.orders)}
    def state_hash(self):
        return digest({"state":self.snapshot(),"journal":self.events})
    def journal(self):
        return {"contract":asdict(self.contract),"start":self.start,"commands":copy.deepcopy(self.events)}
    @classmethod
    def replay(cls,journal):
        eng=cls(Contract(**journal["contract"]),journal["start"])
        for c in journal["commands"]: eng.apply(c)
        return eng
