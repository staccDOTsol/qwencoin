"""Regtest native carrier v1: OP_RETURN order envelopes, then one hash-committed header."""
import json
from .state import BLOCK_FIELDS, BODY_MAX, HASH, MAX_BLOCK_BYTES, MAX_ORDERS, BlockError, Validator, hex_re, need, wire

ORDER = b"QCSO\x01"
COMMIT = b"QCSC\x01"

def unpack_json(raw):
    def unique(pairs):
        d=dict(pairs)
        if len(d)!=len(pairs):raise ValueError("duplicate keys")
        return d
    def illegal(_):raise ValueError("integer required")
    try: obj=json.loads(raw,object_pairs_hook=unique,parse_constant=illegal,parse_float=illegal)
    except (ValueError,UnicodeError,RecursionError): raise BlockError("invalid_carrier_json") from None
    need(wire(obj)==raw,"noncanonical_carrier_json")
    return obj

def pack(block,native_parent):
    """Return ordered payloads, intended as one order or marker per OP_RETURN output."""
    need(type(block) is dict and block.keys()==BLOCK_FIELDS and hex_re(native_parent,HASH),"invalid_carrier_block")
    return [ORDER+wire(o) for o in block["orders"]]+[COMMIT+wire({"native_parent":native_parent,**{k:v for k,v in block.items() if k!="orders"}})]

def unpack(payloads,native_parent):
    """Extract in caller-supplied native (transaction index, output index), never arrival order."""
    marker=None; orders=[]; total=0
    for raw in payloads:
        if raw.startswith(ORDER):
            need(marker is None and len(orders)<MAX_ORDERS and len(raw)<=BODY_MAX+len(ORDER),"invalid_carrier_order_position")
            total+=len(raw); need(total<=MAX_BLOCK_BYTES+len(ORDER)*MAX_ORDERS,"oversize_carrier")
            orders.append(unpack_json(raw[len(ORDER):]))
        elif raw.startswith(COMMIT):
            need(marker is None and len(raw)<=512+len(COMMIT),"invalid_carrier_commit_position")
            marker=unpack_json(raw[len(COMMIT):])
            need(type(marker) is dict and marker.keys()==(BLOCK_FIELDS-{"orders"})|{"native_parent"},"invalid_carrier_marker")
            need(marker.pop("native_parent")==native_parent,"wrong_native_parent")
    need(not orders or marker is not None,"missing_carrier_commit")
    return None if marker is None else {**marker,"orders":orders}

def payload(script):
    """Read one canonical Bitcoin data push; ignore unrelated script forms."""
    try:
        buf=bytes.fromhex(script)
        if len(buf)<2 or buf[0]!=0x6a:return None
        opcode=buf[1]; offset=2
        if opcode<=75: width=opcode
        elif opcode==0x4c and len(buf)>=3:
            width=buf[2];offset=3
            if width<=75:return None
        elif opcode==0x4d and len(buf)>=4:
            width=int.from_bytes(buf[2:4],"little");offset=4
            if width<=255:return None
        elif opcode==0x4e and len(buf)>=6:
            width=int.from_bytes(buf[2:6],"little");offset=6
            if width<=65535:return None
        else:return None
        if offset+width!=len(buf):return None
        return buf[offset:]
    except (TypeError,ValueError): return None

def extract(block):
    """Return tagged wire payloads in committed native ordering plus their tx/vout positions."""
    rows=[]
    for ti,tx in enumerate(block["tx"]):
        for vi,vout in enumerate(tx["vout"]):
            raw=payload(vout["scriptPubKey"]["hex"])
            if raw and raw.startswith((ORDER,COMMIT)):
                need(ti!=0,"coinbase_carrier_unsupported")
                rows.append((ti,vi,raw))
    return rows

class NativeFeed:
    """Mirror one trusted local Bitcoin Core regtest's active chain into an application validator.

    The RPC validates hash/PoW/selection and block data. This feed only validates the
    sidecar rules and cannot change native validity or select a competing PoW chain.
    """
    def __init__(self,config,rpc):
        self.rpc=rpc
        self.validator=Validator(config)
        c=config.descriptor
        self.anchor=c["anchor"]
        self.height=c["activation_height"]
        self.native=[]
        try:
            self._network(c)
        except BaseException:
            self.validator.close();raise
    def _network(self,c):
        need(self.rpc("getblockchaininfo")["chain"]=="regtest","local_regtest_only")
        need(self.rpc("getblockhash",0)==c["native_genesis"],"wrong_native_genesis")
        need(self.rpc("getblockhash",self.height)==self.anchor,"native_anchor_not_active")
    def close(self):self.validator.close()
    def __enter__(self):return self
    def __exit__(self,*_):self.close()
    def sync(self):
        rpc=self.rpc
        before=rpc("getblockchaininfo")
        need(before["chain"]=="regtest","local_regtest_only")
        to_height=before["blocks"]
        need(to_height>=self.height and rpc("getblockhash",self.height)==self.anchor,"native_anchor_not_active")
        removed=[]; added=[]
        while self.native:
            old=self.native[-1]
            if old["height"]<=to_height and rpc("getblockhash",old["height"])==old["native_hash"]:break
            removed.append({"native_hash":old["native_hash"],**self.validator.disconnect(old["block_id"])});self.native.pop()
        for h in range(self.height+len(self.native)+1,to_height+1):
            parent=self.native[-1]["native_hash"] if self.native else self.anchor
            nh=rpc("getblockhash",h)
            b=rpc("getblock",nh,2)
            need(b["hash"]==nh and b["height"]==h and b["previousblockhash"]==parent,"wrong_native_hash_parent_or_height")
            slots=extract(b)
            blk=unpack([raw for _,_,raw in slots],parent)
            if blk is None:blk=self.validator.propose([])
            need(rpc("getblockhash",h)==nh,"native_tip_changed_retry")
            applied=self.validator.connect(blk)
            row={"native_hash":nh,"native_parent":parent,"height":h,"carrier_positions":[(i,j) for i,j,_ in slots],**applied}
            self.native.append(row); added.append(row)
        need(rpc("getbestblockhash")==before["bestblockhash"],"native_tip_changed_retry")
        return {"tip":self.validator.tip(),"native_tip":self.native[-1]["native_hash"] if self.native else self.anchor,"added":added,"removed":removed}
