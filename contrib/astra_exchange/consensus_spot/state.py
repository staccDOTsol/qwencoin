"""Deterministic local validator. It neither chooses a PoW chain nor writes to one."""
from __future__ import annotations
from dataclasses import dataclass
import hashlib
import json
import re
import threading
from contextlib import contextmanager
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from clob import Engine, Reject

VERSION = 1
USER_OPS = frozenset({"place","amend","cancel","batch_cancel","cancel_all"})
BODY_MAX = 4096
MAX_ORDERS = 128
MAX_BLOCK_BYTES = 131072
MAX_OPEN = 512
MAX_I64 = 2**63-1
BLOCK_FIELDS = {"v","domain","height","parent","tx_root","state_root","orders"}
SIGNED_FIELDS = {"v","domain","account","nonce","expires","command","sig"}
NETWORK = re.compile(r"regtest:[a-z0-9][a-z0-9.-]{0,62}\Z")
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_./:@-]{0,95}\Z")
HASH = re.compile(r"[0-9a-f]{64}\Z")
SIG = re.compile(r"[0-9a-f]{128}\Z")
FINALITY_LABEL = "canonical on current tip; reversible on reorg"

class BlockError(ValueError):
    def __init__(self,code):
        self.code=code
        super().__init__(code)

def need(ok,code):
    if not ok: raise BlockError(code)

def _wire_type(x,depth=0):
    need(depth<=12,"wire_nesting_limit")
    if x is None or type(x) is bool:return
    if type(x) is int:
        need(-MAX_I64-1<=x<=MAX_I64,"wire_integer_limit");return
    if type(x) is str:
        need(x.isascii(),"wire_nonascii");return
    if type(x) is list:
        for z in x:_wire_type(z,depth+1)
        return
    if type(x) is dict:
        for k,v in x.items():
            need(type(k) is str and k.isascii(),"wire_nonascii_key")
            _wire_type(v,depth+1)
        return
    raise BlockError("invalid_wire_object")

def wire(x):
    _wire_type(x)
    try: return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")
    except (ValueError,TypeError,UnicodeError,RecursionError): raise BlockError("invalid_wire_object") from None

def digest(tag,payload):
    return hashlib.sha256(tag+b"\x00"+payload).hexdigest()

def root(tag,obj): return digest(tag,wire(obj))

def token(a): return type(a) is str and TOKEN.fullmatch(a) is not None
def hex_re(a,rx): return type(a) is str and rx.fullmatch(a) is not None
def int_range(n,lo,hi=MAX_I64): return type(n) is int and lo<=n<=hi
def shape(obj,keys): return type(obj) is dict and obj.keys()==keys

def public_key(key):
    return key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw).hex()

class Config:
    """A frozen consensus descriptor for one local regtest domain, not wallet/custody authority."""
    __slots__=("_descriptor","_domain","_anchor","_height","_sealed")
    def __init__(self,*,network,native_genesis,anchor,activation_height,keyring,instruments,balances):
        need(type(network) is str and NETWORK.fullmatch(network),"local_regtest_only")
        need(hex_re(native_genesis,HASH) and hex_re(anchor,HASH),"invalid_anchor")
        need(int_range(activation_height,0,2**31-1),"invalid_activation_height")
        need(type(keyring) is dict and 1<=len(keyring)<=64,"invalid_keyring")
        need(all(token(k) and hex_re(v,HASH) for k,v in keyring.items()),"invalid_key")
        need(len(set(keyring.values()))==len(keyring),"duplicate_key")
        need(type(instruments) is list and 1<=len(instruments)<=32,"invalid_instruments")
        need(type(balances) is list and len(balances)<=256,"invalid_balances")
        # One canonical order, irrespective of caller order for snapshot lists. Validate via engine once.
        self._descriptor=wire({"v":VERSION,"rules":"consensus-spot-regtest-v1","network":network,
          "native_genesis":native_genesis,"anchor":anchor,"activation_height":activation_height,
          "keyring":keyring,"instruments":sorted(instruments,key=wire),"balances":sorted(balances,key=wire)})
        need(len(self._descriptor)<=65536,"descriptor_too_large")
        self._domain=digest(b"QWEN/SPOT/DOMAIN/V1",self._descriptor)
        self._anchor=root(b"QWEN/SPOT/ACTIVATE/V1",{"domain":self._domain,"native_anchor":anchor,"activation_height":activation_height})
        self._height=activation_height
        with Engine(":memory:") as ex:
            self._bootstrap(ex)
        self._sealed=True
    def __setattr__(self,key,value):
        if getattr(self,"_sealed",False): raise AttributeError("immutable consensus configuration")
        object.__setattr__(self,key,value)
    @property
    def descriptor(self): return json.loads(self._descriptor)
    @property
    def domain(self): return self._domain
    @property
    def anchor(self): return self._anchor
    @property
    def activation_height(self): return self._height
    def _pubkeys(self): return {k:Ed25519PublicKey.from_public_bytes(bytes.fromhex(v)) for k,v in self.descriptor["keyring"].items()}
    def _bootstrap(self,ex):
        desc=self.descriptor
        assets=set()
        try:
            for i,row in enumerate(desc["instruments"]):
                need(type(row) is dict and not ({"id","op"}&row.keys()),"invalid_bootstrap_instrument")
                ex.execute({"op":"instrument","id":f"genesis-i{i}",**row})
                assets.update((row["base"],row["quote"]))
            seen=set()
            for i,row in enumerate(desc["balances"]):
                need(shape(row,{"account","asset","amount"}),"invalid_bootstrap_balance")
                need(type(row["account"]) is str and type(row["asset"]) is str,"invalid_bootstrap_balance")
                key=(row["account"],row["asset"])
                need(row["account"] in desc["keyring"] and row["asset"] in assets and key not in seen,"invalid_bootstrap_balance")
                ex.execute({"op":"credit","id":f"genesis-c{i}",**row}); seen.add(key)
        except Reject as ex:
            raise BlockError("invalid_bootstrap_"+ex.code) from None

def sign_order(config,key,account,nonce,expires,command):
    """Offline wallet operation. Account/op ID allocation is consensus-derived, never caller supplied."""
    need(isinstance(key,Ed25519PrivateKey),"invalid_signing_key")
    body={"v":VERSION,"domain":config.domain,"account":account,"nonce":nonce,"expires":expires,"command":command}
    body=json.loads(wire(body))
    body["sig"]=key.sign(b"QWEN/SPOT/ORDER/V1\x00"+wire(body)).hex()
    return body

@dataclass(frozen=True)
class _Active:
    block: bytes
    block_id: str
    state_root: str
    outcomes: bytes

class Validator:
    """Executes blocks under a fixed config. A native-chain adapter must feed active history."""
    def __init__(self,config):
        need(isinstance(config,Config),"invalid_config")
        self.config=config
        self._keys=config._pubkeys()
        self._active=[]
        self._nonces={}
        self._lock=threading.RLock()
        self._engine=Engine(":memory:")
        self.config._bootstrap(self._engine)
        self._initial=self._state(self._engine,{},[])
    def __enter__(self): return self
    def __exit__(self,*args): self.close()
    def close(self):
        with self._lock: self._engine.close()
    @staticmethod
    def _command(struct,who,n):
        need(type(struct) is dict and "id" not in struct and "account" not in struct,"invalid_command_envelope")
        op=struct.get("op")
        need(type(op) is str and op in USER_OPS,"forbidden_op")
        return {**struct,"account":who,"id":f"order-nonce:{n}"}
    def preflight(self,order,height=None):
        """Verifies canonical envelope and signature, but certifies no inclusion, position or fill."""
        with self._lock:
            h=self.config.activation_height+len(self._active)+1 if height is None else height
            need(int_range(h,self.tip()["height"]+1,2**31-1),"invalid_preflight_height")
            who,n,_=self._verify(order,h,self._nonces)
            return {"status":"provisional_only","account":who,"nonce":n,"included":False,
                    "as_of_tip":self.tip()["block_id"]}
    def _verify(self,order,height,nonces):
        need(shape(order,SIGNED_FIELDS) and len(wire(order))<=BODY_MAX,"invalid_order_envelope")
        need(type(order["v"]) is int and order["v"]==VERSION,"invalid_order_version")
        need(order["domain"]==self.config.domain,"wrong_domain")
        who,n,expires=order["account"],order["nonce"],order["expires"]
        need(token(who) and who in self._keys,"unknown_signer")
        need(int_range(n,1),"invalid_nonce")
        need(n==nonces.get(who,0)+1,"nonce_not_next")
        need(int_range(expires,0,2**31-1) and height<=expires,"expired_order")
        cmd=self._command(order["command"],who,n)
        need(hex_re(order["sig"],SIG),"invalid_signature")
        try:
            self._keys[who].verify(bytes.fromhex(order["sig"]),b"QWEN/SPOT/ORDER/V1\x00"+wire({k:v for k,v in order.items() if k!="sig"}))
        except (InvalidSignature,ValueError): raise BlockError("invalid_signature") from None
        return who,n,cmd
    def tip(self):
        with self._lock:
            a=self._active[-1] if self._active else None
            return {"height":self.config.activation_height+len(self._active),"block_id":a.block_id if a else self.config.anchor,
                    "state_root":a.state_root if a else self._initial,"domain":self.config.domain,"status":FINALITY_LABEL}
    def _state(self,engine,nonces,outcomes):
        return root(b"QWEN/SPOT/STATE/V1",{"domain":self.config.domain,
                     "engine":engine.state_hash(),"nonces":nonces,"outcomes":outcomes})
    def _execute(self,engine,nonces,orders,height):
        need(type(orders) is list and len(orders)<=MAX_ORDERS and len(wire(orders))<=MAX_BLOCK_BYTES,"oversize_block")
        outcomes=[]
        for pos,row in enumerate(orders):
            who,n,cmd=self._verify(row,height,nonces)
            nonces[who]=n
            try:
                if cmd["op"]=="place" and engine.one("SELECT count(*) FROM orders WHERE status='open'")[0]>=MAX_OPEN:
                    raise Reject("regtest_open_order_limit")
                receipt=engine.execute(cmd)
            except Reject as ex:
                outcomes.append({"position":pos,"account":who,"nonce":n,"status":"included_rejected","code":ex.code})
            else:
                # The Engine can return the original transaction receipt for a fresh client-ID duplicate.
                # Do not turn repeated receipts into another consensus fill/event.
                prior=engine.one("SELECT max(seq) FROM commands")[0]
                old_request=receipt["seq"]!=prior
                outcomes.append({"position":pos,"account":who,"nonce":n,
                                 "status":"included_duplicate" if old_request else "included_executed",
                                 "seq":receipt["seq"],"events":[] if old_request else receipt["events"]})
        if not engine.audit()["ok"]: raise BlockError("state_invariant")
        return outcomes
    @contextmanager
    def _candidate(self):
        with Engine(":memory:") as ex:
            self._engine.db.backup(ex.db)
            yield ex
    def _build(self,engine,nonces,orders,parent,height):
        outcomes=self._execute(engine,nonces,orders,height)
        return {"v":VERSION,"domain":self.config.domain,"height":height,"parent":parent,
                "tx_root":root(b"QWEN/SPOT/ORDER-LIST/V1",orders),"state_root":self._state(engine,nonces,outcomes),"orders":orders},outcomes
    def propose(self,orders):
        """Build a candidate commitment. This does not mutate or emit canonical state."""
        need(type(orders) is list and len(orders)<=MAX_ORDERS,"oversize_block")
        encoded=wire(orders); need(len(encoded)<=MAX_BLOCK_BYTES,"oversize_block")
        with self._lock, self._candidate() as ex:
            t=self.tip()
            need(t["height"]<2**31-1,"invalid_target_height")
            return self._build(ex,dict(self._nonces),json.loads(encoded),t["block_id"],t["height"]+1)[0]
    @staticmethod
    def block_id(block):
        return root(b"QWEN/SPOT/BLOCK/V1",{k:v for k,v in block.items() if k!="orders"})
    def connect(self,block):
        """Validate and apply atomically. A bad or losing block leaves live state untouched."""
        need(shape(block,BLOCK_FIELDS),"invalid_block_envelope")
        need(type(block["v"]) is int and block["v"]==VERSION and block["domain"]==self.config.domain,"wrong_domain_or_version")
        need(int_range(block["height"],1,2**31-1),"wrong_parent_or_height")
        need(all(hex_re(block[f],HASH) for f in ("parent","tx_root","state_root")),"invalid_commitment")
        need(type(block["orders"]) is list and len(block["orders"])<=MAX_ORDERS,"oversize_block")
        raw=wire(block); need(len(raw)<=MAX_BLOCK_BYTES+512,"oversize_block")
        block=json.loads(raw)
        with self._lock:
            t=self.tip()
            need(block["parent"]==t["block_id"] and block["height"]==t["height"]+1,"wrong_parent_or_height")
            need(block["tx_root"]==root(b"QWEN/SPOT/ORDER-LIST/V1",block["orders"]),"bad_tx_root")
            with self._candidate() as copy:
                n=dict(self._nonces)
                verified,outcomes=self._build(copy,n,block["orders"],t["block_id"],t["height"]+1)
                need(verified==block,"bad_state_root")
                rid=self.block_id(block)
                rec=_Active(raw,rid,verified["state_root"],wire(outcomes))
                copy.db.backup(self._engine.db)
                self._nonces=n; self._active.append(rec)
            return self._receipt(rec,block["height"])
    def _receipt(self,r,height):
        return {"block_id":r.block_id,"height":height,"state_root":r.state_root,
                "status":FINALITY_LABEL,"outcomes":json.loads(r.outcomes)}
    def blocks(self):
        """Export ordered consensus transcript to rebuild from native-validated history."""
        with self._lock: return [json.loads(r.block) for r in self._active]
    def disconnect(self,block_id):
        with self._lock:
            need(self._active and block_id==self._active[-1].block_id,"not_active_tip")
            with Validator(self.config) as clean:
                for row in self._active[:-1]: clean.connect(json.loads(row.block))
                old=self._active[-1]; removed=self._receipt(old,self.tip()["height"])
                clean._engine.db.backup(self._engine.db)
                self._nonces=dict(clean._nonces);self._active=list(clean._active)
            return {"reverted":removed["block_id"],"outcomes_removed":removed["outcomes"],"tip":self.tip(),
                    "action":"resnapshot; cursors alone are not branch-safe"}
    def book(self,symbol):
        with self._lock: return {"tip":self.tip(),**self._engine.book(symbol)}
    def account(self,account):
        with self._lock: return {"tip":self.tip(),**self._engine.account(account)}
    def events(self,after=0,limit=100,account=None,at_tip=None):
        with self._lock:
            tip=self.tip()
            if at_tip is not None and at_tip!=tip["block_id"]:
                return {"tip":tip,"resnapshot_required":True,"events":[]}
            return {"tip":tip,"resnapshot_required":False,"events":self._engine.events(after,limit,account)}
