"""Optional synthetic regtest-only pooled backing for two declared claim types.
These balances cannot be withdrawn on Bitcoin or with a physical custodian."""
from fractions import Fraction as F
import json
from .launch import BPS,MAX,ident,integer,ceil,floor,h,encode,fail

class BackedIssuer:
    def __init__(self,book):
        self.book=book
        self.db=book.db
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS fun_backing(asset TEXT PRIMARY KEY REFERENCES fun_assets(id),policy TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS fun_backed_bal(asset TEXT NOT NULL REFERENCES fun_assets(id),owner TEXT NOT NULL,backing INTEGER NOT NULL,units INTEGER NOT NULL,PRIMARY KEY(asset,owner));
        CREATE TABLE IF NOT EXISTS fun_backed_receipts(asset TEXT NOT NULL REFERENCES fun_assets(id),id TEXT NOT NULL,digest TEXT NOT NULL,result TEXT NOT NULL,PRIMARY KEY(asset,id));
        """)
    def enroll(self,asset):
        """Read economic rules from committed terms digest; enrollment cannot alter them."""
        a=self.book.asset(asset);m=a["manifest"];mode=m["claim"]["type"]
        if a["activation"] is None or mode not in ("collateral_tracker","physical_redemption"):fail("activated backed asset required")
        policy=policy_for(mode)
        if m["claim"]["terms_digest"]!=h(policy):fail("unrecognized backing terms")
        with self.book.tx():
            if self.db.execute("SELECT 1 FROM fun_backing WHERE asset=?",(asset,)).fetchone():return policy
            if a["supply"]!=0 or m["supply"]["genesis_units"]!=0:fail("must start fully funded, zero genesis units")
            self.db.execute("INSERT INTO fun_backing VALUES(?,?)",(asset,encode(policy)))
        return policy
    def _policy(self,asset):
        row=self.db.execute("SELECT policy FROM fun_backing WHERE asset=?",(asset,)).fetchone()
        if not row:fail("unknown backing program")
        return json.loads(row[0])
    def _balance(self,asset,owner):
        row=self.db.execute("SELECT backing,units FROM fun_backed_bal WHERE asset=? AND owner=?",(asset,owner)).fetchone()
        return (row[0],row[1]) if row else (0,0)
    def _add(self,asset,owner,b,u):
        b0,u0=self._balance(asset,owner);b1,u1=integer(b0+b),integer(u0+u)
        self.db.execute("INSERT INTO fun_backed_bal VALUES(?,?,?,?) ON CONFLICT(asset,owner) DO UPDATE SET backing=excluded.backing,units=excluded.units",(asset,owner,b1,u1))
    def balance(self,asset,owner):
        b,u=self._balance(asset,ident(owner));return {"backing_atoms":b,"asset_atoms":u}
    def seed_fixture_collateral(self,asset,owner,n):
        """Privileged test faucet. Never expose in production or a signing endpoint."""
        self._policy(asset);ident(owner);integer(n,1)
        if owner.startswith("system:"):fail("reserved owner")
        with self.book.tx():self._add(asset,owner,n,0)
    def settle(self,asset,owner,request_id,operation,units,*,round_us,height,recipient=None):
        ident(owner);ident(request_id);integer(units,1);integer(round_us);integer(height)
        if owner.startswith("system:"):fail("reserved owner")
        if operation not in ("mint","redeem","transfer"):fail("unknown backing operation")
        if operation=="transfer":
            ident(recipient)
            if recipient==owner or recipient.startswith("system:"):fail("bad recipient")
        elif recipient is not None:fail("unexpected recipient")
        digest=h(["FUN-BACKING-COMMAND-v1",asset,owner,operation,units,round_us,height,recipient])
        with self.book.tx():
            duplicate=self.db.execute("SELECT digest,result FROM fun_backed_receipts WHERE asset=? AND id=?",(asset,request_id)).fetchone()
            if duplicate:
                if duplicate["digest"]!=digest:fail("idempotency conflict")
                return json.loads(duplicate["result"])
            policy=self._policy(asset);m=self.book.asset(asset);supply=m["supply"];a=m["manifest"]
            vault="system:backing";locked=self._balance(asset,vault)[0]
            backing=0;proofs=None;delta=0
            if operation=="transfer":
                self._add(asset,owner,0,-units);self._add(asset,recipient,0,units)
            else:
                if operation=="mint" and units+supply>a["supply"]["cap_units"]:fail("supply cap")
                if operation=="redeem" and units>supply:fail("insufficient supply")
                if policy["denomination"]=="fixture_receipt_atom":
                    # One externally issued fixture receipt atom per issued token atom, by definition.
                    backing=units
                else:
                    r=self.book.reference(asset,round_us,height);proofs=r["legs"];S=10**a["decimals"]
                    if operation=="mint":backing=ceil(F(r["high_sats"]*units*policy["initial_ratio_bps"],S*BPS))
                    else:
                        # Uniform pro-rata haircut under a gap: no early redeemer drains remaining holders.
                        backing=min(floor(F(r["low_sats"]*units,S)),locked*units//supply)
                if not backing:fail("dust redemption or backing exhausted")
                if operation=="mint":
                    self._add(asset,owner,-backing,units);self._add(asset,vault,backing,0);delta=units
                else:
                    self._add(asset,owner,backing,-units);self._add(asset,vault,-backing,0);delta=-units
                self.db.execute("UPDATE fun_assets SET supply=? WHERE id=?",(integer(supply+delta),asset))
            outstanding=sum(x[0] for x in self.db.execute("SELECT units FROM fun_backed_bal WHERE asset=?",(asset,)))
            if outstanding!=supply+delta:fail("issued units conservation")
            result={"asset":asset,"owner":owner,"operation":operation,"recipient":recipient,"units":units,"backing_atoms":backing,"denomination":policy["denomination"],"locked_after":self._balance(asset,vault)[0],"supply_after":supply+delta,"round_us":round_us,"height":height,"proof_legs":proofs,"simulation_only":True}
            self.db.execute("INSERT INTO fun_backed_receipts VALUES(?,?,?,?)",(asset,request_id,digest,encode(result)));return result

def policy_for(mode):
    if mode=="physical_redemption":return {"version":1,"mode":mode,"denomination":"fixture_receipt_atom","initial_ratio_bps":BPS,"real_physical_redemption":False}
    if mode=="collateral_tracker":return {"version":1,"mode":mode,"denomination":"synthetic_btc_sat","initial_ratio_bps":15000,"redeem":"target_low_or_pro_rata_available","surplus":"locked_in_pool","stale_reference":"halt"}
    fail("unsupported claim mode")
