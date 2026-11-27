"""Accept only data queried from locally configured Bitcoin regtest nodes, not caller JSON.
A block-confirmed spend proves consensus accepted the branch. Branch hints and txids prove nothing by themselves.
"""
from dataclasses import dataclass, asdict
from decimal import Decimal
import hashlib, json, re, sqlite3

class Reject(ValueError): pass

def need(ok, why):
    if not ok: raise Reject(why)

def hx(value, n):
    return isinstance(value,str) and re.fullmatch('[0-9a-f]{'+str(2*n)+'}',value) is not None

def whole(n,lo=1,hi=2**63-1):
    return type(n) is int and lo<=n<=hi

def atoms(n):
    a=Decimal(str(n))*100_000_000
    need(a.is_finite() and a==a.to_integral_value(), 'non-integral amount')
    return int(a)

def key(s):
    # reject invalid and uncompressed secp256k1 points
    need(hx(s,33) and s[:2] in ('02','03'),'invalid public key')
    x=int(s[2:],16); p=2**256-2**32-977
    need(x<p and pow((x**3+7)%p,(p-1)//2,p)==1,'invalid public key point')
    return bytes.fromhex(s)

def script(hashlock, pay, refund, expiry):
    need(hx(hashlock,32) and pay!=refund,'invalid HTLC terms')
    need(whole(expiry,500000000,0xffffffff),'unix CLTV required')
    n=expiry.to_bytes((expiry.bit_length()+7)//8,'little')
    if n[-1]&128: n+=b'\x00'
    return (b'\x63\x82\x01\x20\x88\xa8\x20'+bytes.fromhex(hashlock)+b'\x88\x21'+key(pay)
        +b'\x67'+bytes([len(n)])+n+b'\xb1\x75\x21'+key(refund)+b'\x68\xac')

@dataclass(frozen=True)
class Leg:
    chain:str; txid:str; vout:int; amount:int; pay:str; refund:str; expiry:int
    depth:int=2
    def check(self):
        need(bool(re.fullmatch(r'[A-Z][A-Z0-9_-]{0,31}',self.chain)) and hx(self.txid,32) and whole(self.vout,0,100000),'bad outpoint')
        need(whole(self.amount) and whole(self.depth,1,144),'bad amount or depth')

@dataclass(frozen=True)
class Terms:
    trade_id:str; symbol:str; buyer:str; seller:str; hashlock:str; base:Leg; quote:Leg
    # buyer first locks quote (long), seller counterlocks base (short)
    def check(self):
        for l in [self.base,self.quote]:
            l.check(); script(self.hashlock,l.pay,l.refund,l.expiry)
        need(bool(self.trade_id and self.symbol and self.buyer and self.seller) and self.buyer!=self.seller,'trade binding')
        need(self.base.chain!=self.quote.chain,'two distinct locally bound chains required')
        need(self.quote.expiry-self.base.expiry>=3600,'unsafe refund separation')
        # v1 uses the same role key on both legs. A distinct key per chain requires a separately authenticated binding.
        need(self.base.pay==self.quote.refund and self.base.refund==self.quote.pay,'beneficiary/refund keys not crossed')
    def fingerprint(self):
        return hashlib.sha256(json.dumps(asdict(self),sort_keys=True,separators=(',',':')).encode()).hexdigest()

def tip(rpc):
    i=rpc('getblockchaininfo')
    need(i['chain']=='regtest','non-regtest node rejected')
    return i

def active(rpc, txid, depth):
    t=rpc('getrawtransaction',txid,True)
    need(t.get('txid')==txid and hx(t.get('blockhash'),32),'transaction not in block')
    b=rpc('getblockheader',t['blockhash'])
    need(whole(b.get('confirmations'),depth) and rpc('getblockhash',b['height'])==t['blockhash'],'not sufficiently deep in active chain')
    return t

def evidence(rpc, leg, hashlock, spend=None, precheck=None):
    """rpc is trusted operator-wired, not selected from request input. Query/finality failures always abort."""
    leg.check(); witness=script(hashlock,leg.pay,leg.refund,leg.expiry)
    expected='0020'+hashlib.sha256(witness).hexdigest(); start=tip(rpc)
    f=active(rpc,leg.txid,leg.depth)
    outs=[o for o in f['vout'] if o['n']==leg.vout]
    need(len(outs)==1 and outs[0]['scriptPubKey']['hex']==expected and atoms(outs[0]['value'])==leg.amount,'lock script/amount/outpoint mismatch')
    if precheck is not None: # optional operator-wired v8 callback; not accepted as proof of any branch
        p=precheck(leg,outs[0])
        need(p.get('checked') is True and p.get('verified') is True and p.get('txid')==leg.txid
            and p.get('observed_sats')==leg.amount and p.get('confs',0)>=leg.depth,'v8 funding precheck inconclusive')
    utxo=rpc('gettxout',leg.txid,leg.vout,True)
    if spend is None:
        need(utxo is not None and utxo['scriptPubKey']['hex']==expected and atoms(utxo['value'])==leg.amount,'missing/spent lock; spender proof required')
        state='locked'; anchor=f['blockhash']
    else:
        need(hx(spend,32) and utxo is None,'not spent or invalid spending txid')
        tx=active(rpc,spend,leg.depth)
        vin=[v for v in tx['vin'] if v.get('txid')==leg.txid and v.get('vout')==leg.vout]
        need(len(vin)==1,'spend not bound to outpoint')
        w=vin[0].get('txinwitness',[])
        need(len(w) in (3,4) and w[-1]==witness.hex(),'unexpected witness script')
        if len(w)==4:
            need(w[-2]=='01' and hx(w[1],32) and hashlib.sha256(bytes.fromhex(w[1])).hexdigest()==hashlock,'invalid claim witness')
            state='claimed'
        else:
            need(w[-2]=='' and tx['locktime']>=leg.expiry and vin[0]['sequence']<0xffffffff,'invalid CLTV refund')
            state='refunded'
        anchor=tx['blockhash']
    end=tip(rpc)
    need(start['bestblockhash']==end['bestblockhash'],'tip changed during inspection; retry')
    return {'chain':leg.chain,'outpoint':f'{leg.txid}:{leg.vout}','state':state,'spend':spend,
        'funding_block':f['blockhash'],'anchor':anchor,'tip':end['bestblockhash'],'mtp':end['mediantime']}

def funded(terms, nodes, spend_base=None, spend_quote=None, precheck=None):
    terms.check()
    need(nodes[terms.base.chain] is not nodes[terms.quote.chain],'same resolver')
    out=[evidence(nodes[l.chain],l,terms.hashlock,s,(precheck or {}).get(l.chain)) for l,s in
         [(terms.base,spend_base),(terms.quote,spend_quote)]]
    # Each configured node must have a distinct (fork-specific, non-genesis) checkpoint.
    # A shared Bitcoin regtest genesis does not identify two independent networks.
    need(nodes[terms.base.chain]('getblockhash',1)!=nodes[terms.quote.chain]('getblockhash',1),'indistinguishable chains at height one')
    need(all(tip(nodes[l.chain])['bestblockhash']==o['tip'] for l,o in zip((terms.base,terms.quote),out)),'tip changed before decision')
    states=[o['state'] for o in out]
    if states==['claimed','claimed']: state='settled'
    elif states==['refunded','refunded']: state='refunded'
    elif states==['locked','locked'] and max(o['mtp'] for o in out)+1800<terms.base.expiry: state='reveal_window'
    else: state='pending'
    return {'state':state,'terms_hash':terms.fingerprint(),'legs':out}

class Gate:
    """Register only authenticated two-party terms and chain:key bindings upstream, never accept arbitrary client terms."""
    def __init__(self, db):
        self.db=sqlite3.connect(db,timeout=10)
        self.db.executescript("""
          PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
          CREATE TABLE IF NOT EXISTS agreements(trade TEXT PRIMARY KEY, terms_hash TEXT NOT NULL, terminal TEXT);
          CREATE TABLE IF NOT EXISTS chains(asset TEXT PRIMARY KEY, genesis TEXT, firstblock TEXT UNIQUE);
          CREATE TABLE IF NOT EXISTS keys(account TEXT PRIMARY KEY, pub TEXT NOT NULL UNIQUE);
          CREATE TABLE IF NOT EXISTS hashlocks(hashlock TEXT PRIMARY KEY, trade TEXT NOT NULL UNIQUE);
          CREATE TABLE IF NOT EXISTS locks(chain TEXT, txid TEXT, n INTEGER, owner TEXT NOT NULL, PRIMARY KEY(chain,txid,n));
        """)
    def close(self): self.db.close()
    def pin_chain(self,asset,rpc):
        """One-time trusted onboarding from an operator-provisioned isolated regtest node."""
        tip(rpc); g,b=rpc('getblockhash',0),rpc('getblockhash',1)
        need(hx(g,32) and hx(b,32),'invalid chain anchor')
        with self.db:
            self.db.execute('INSERT OR IGNORE INTO chains VALUES(?,?,?)',(asset,g,b))
            need(self.db.execute('SELECT 1 FROM chains WHERE asset=? AND genesis=? AND firstblock=?',(asset,g,b)).fetchone() is not None,'chain anchor conflict')
    def authorize_key(self,account,pub):
        """Privileged OFFLINE provisioning. Authenticate control of the account and both key roles before calling this."""
        key(pub)
        need(isinstance(account,str) and 0<len(account)<=96,'account')
        with self.db:
            self.db.execute('INSERT OR IGNORE INTO keys VALUES(?,?)',(account,pub))
            need(self.db.execute('SELECT 1 FROM keys WHERE account=? AND pub=?',(account,pub)).fetchone() is not None,'account-key conflict')
    def bind(self,t):
        t.check()
        with self.db:
            need(self.db.execute('SELECT 1 FROM keys WHERE account=? AND pub=?',(t.buyer,t.base.pay)).fetchone() is not None
                 and self.db.execute('SELECT 1 FROM keys WHERE account=? AND pub=?',(t.seller,t.quote.pay)).fetchone() is not None,'beneficiary key not registered')
            self.db.execute('INSERT OR IGNORE INTO hashlocks VALUES(?,?)',(t.hashlock,t.trade_id))
            need(self.db.execute('SELECT 1 FROM hashlocks WHERE hashlock=? AND trade=?',(t.hashlock,t.trade_id)).fetchone() is not None,'hashlock reused')
            self.db.execute('INSERT OR IGNORE INTO agreements VALUES(?,?,NULL)',(t.trade_id,t.fingerprint()))
            need(self.db.execute('SELECT terms_hash FROM agreements WHERE trade=?',(t.trade_id,)).fetchone()[0]==t.fingerprint(),'terms changed')
            for l in (t.base,t.quote):
                k=(l.chain,l.txid,l.vout)
                self.db.execute('INSERT OR IGNORE INTO locks VALUES(?,?,?,?)',(*k,t.trade_id))
                need(self.db.execute('SELECT owner FROM locks WHERE chain=? AND txid=? AND n=?',k).fetchone()[0]==t.trade_id,'outpoint already assigned')
    def register(self,t,engine):
        claim=engine.settlement_claim(t.trade_id)
        # base and quote leg chain names equal their native asset symbols under this regtest profile.
        need(claim['symbol']==t.symbol and claim['buyer']==t.buyer and claim['seller']==t.seller
            and claim['base']==t.base.chain and claim['quote']==t.quote.chain
            and claim['lot_size']*claim['qty']==t.base.amount and claim['price']*claim['qty']==t.quote.amount,'trade mismatch')
        self.bind(t)
    def process(self,t,engine,nodes,spend_base=None,spend_quote=None,precheck=None):
        for l in (t.base,t.quote):
            rpc=nodes[l.chain]
            tip(rpc)
            anchor=self.db.execute('SELECT genesis,firstblock FROM chains WHERE asset=?',(l.chain,)).fetchone()
            need(anchor is not None and anchor==(rpc('getblockhash',0),rpc('getblockhash',1)),'unregistered or wrong chain anchor')
        self.register(t,engine)
        state=funded(t,nodes,spend_base,spend_quote,precheck)
        old=self.db.execute('SELECT terminal FROM agreements WHERE trade=?',(t.trade_id,)).fetchone()[0]
        need(old is None or old==state['state'],'post-finality reorg/changed outcome: operator reconciliation required')
        if state['state'] in ('settled','refunded'):
            receipt=engine.execute({'op':'settle','id':'htlc-'+t.fingerprint()[:40], 'trade_id':t.trade_id,'outcome':state['state']})
            with self.db: self.db.execute('UPDATE agreements SET terminal=? WHERE trade=?',(state['state'],t.trade_id))
            state['ledger_receipt']=receipt
        return state

def bridge(gate,engine,terms,nodes,**kwargs):
    return gate.process(terms,engine,nodes,**kwargs)
