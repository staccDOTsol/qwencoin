"""Two disposable, disconnected Bitcoin Core regtests. All keys/coins generated locally. No real endpoints allowed."""
import contextlib, hashlib, json, os, secrets, shutil, socket, struct, subprocess, tempfile, time
from dataclasses import replace
from decimal import Decimal
from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec,utils
from .gate import Leg,Terms,Gate,Reject,funded,script

def dsha(buf): return hashlib.sha256(hashlib.sha256(buf).digest()).digest()
def vv(b):
    assert len(b)<253
    return bytes([len(b)])+b
def h256(b): return hashlib.sha256(b).hexdigest()
def pub(p): return p.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.CompressedPoint).hex()
def freeport():
    with socket.socket() as s:
        s.bind(('127.0.0.1',0)); return s.getsockname()[1]
class Local:
    # This helper creates its own RPC cookie in a brand-new, throwaway directory.
    def __init__(self,datadir,bin_dir):
        self.path=Path(datadir);self.path.mkdir(mode=0o700); self.bin=Path(bin_dir)
        self.args=['-regtest','-datadir='+str(self.path),'-rpcport='+str(freeport())]
    def __enter__(self):
        self.proc=subprocess.Popen([str(self.bin/'bitcoind'),*self.args,'-listen=0','-connect=0','-dnsseed=0','-discover=0','-listenonion=0','-upnp=0','-txindex=1','-fallbackfee=0.0002','-printtoconsole=0'],stderr=subprocess.PIPE)
        try:
            self.call('getblockchaininfo',wait=True)
            self.call('createwallet','sandbox')
            self.address=self.call('getnewaddress')
            self.mine(101)
        except BaseException:
            self.__exit__(None,None,None);raise
        return self
    def __exit__(self,*_):
        if self.proc.poll() is None:
            self.proc.terminate(); self.proc.wait(timeout=30)
        self.proc.stderr.close()
    def call(self,method,*p,wait=False):
        args=[str(self.bin/'bitcoin-cli'),*self.args]
        if wait: args+=['-rpcwait','-rpcwaittimeout=8']
        cp=subprocess.run([*args,method,*[x if isinstance(x,str) else json.dumps(x) for x in p]],capture_output=True,text=True,timeout=20)
        if cp.returncode: raise RuntimeError(cp.stderr.strip() or 'RPC call failed')
        s=cp.stdout.strip()
        if method in {'getblockhash','getnewaddress','sendtoaddress','sendrawtransaction'}: return s
        if not s: return None
        try: return json.loads(s,parse_float=Decimal)
        except ValueError: return s
    def mine(self,n): return self.call('generatetoaddress',n,self.address)
    def lock(self,chain,amount,secret,pay,refund,expiry):
        t=script(h256(secret),pub(pay),pub(refund),expiry)
        addr=self.call('decodescript',t.hex())['segwit']['address']
        txid=self.call('sendtoaddress',addr,f'{Decimal(amount)/10**8:.8f}')
        self.mine(2)
        tx=self.call('getrawtransaction',txid,True)
        ix=next(x['n'] for x in tx['vout'] if x['scriptPubKey']['hex']=='0020'+h256(t))
        return Leg(chain,txid,ix,amount,pub(pay),pub(refund),expiry)
    def spend(self,l,p,hashlock,secret=None):
        # BIP143 SIGHASH_ALL; restrict spend to our temporary node's own wallet.
        pre=bytes.fromhex(l.txid)[::-1]+struct.pack('<I',l.vout); seq=struct.pack('<I',0xfffffffe)
        lock=struct.pack('<I',l.expiry if secret is None else 0); version=struct.pack('<I',2)
        t=script(hashlock,l.pay,l.refund,l.expiry)
        target=bytes.fromhex(self.call('getaddressinfo',self.address)['scriptPubKey'])
        out=struct.pack('<Q',l.amount-1000)+vv(target)
        digest=dsha(version+dsha(pre)+dsha(seq)+pre+vv(t)+struct.pack('<Q',l.amount)+seq+dsha(out)+lock+b'\x01\x00\x00\x00')
        r,s=utils.decode_dss_signature(p.sign(digest,ec.ECDSA(utils.Prehashed(hashes.SHA256()))))
        order=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
        sig=utils.encode_dss_signature(r,min(s,order-s))+b'\x01'
        stack=[sig,b'',t] if secret is None else [sig,secret,b'\x01',t]
        raw=version+b'\x00\x01\x01'+pre+b'\x00'+seq+b'\x01'+out+bytes([len(stack)])+b''.join(vv(s) for s in stack)+lock
        return self.call('sendrawtransaction',raw.hex())

def run(bin_dir):
    from clob import Engine
    assert Path(bin_dir,'bitcoind').is_file() and Path(bin_dir,'bitcoin-cli').is_file()
    checks={}
    with tempfile.TemporaryDirectory(prefix='astra-htlc-') as tmp, Local(Path(tmp)/'a',bin_dir) as a, Local(Path(tmp)/'b',bin_dir) as b, Engine(Path(tmp)/'c.sqlite') as ex:
        nodes={'RBASE':a.call,'RQUOTE':b.call}; db=Path(tmp)/'s.sqlite'; gate=Gate(db)
        for asset, rpc in nodes.items(): gate.pin_chain(asset,rpc)
        def cmd(id,op,**kw): return ex.execute(dict(id=id,op=op,**kw))
        cmd('inst','instrument',symbol='RBASE/RQUOTE',base='RBASE',quote='RQUOTE',lot_size=500_000)
        cmd('a-credit','credit',account='bob',asset='RQUOTE',amount=5_000_000)
        cmd('b-credit','credit',account='alice',asset='RBASE',amount=5_000_000)
        p,q=[ec.generate_private_key(ec.SECP256K1()) for _ in range(2)]
        gate.authorize_key('bob',pub(p)); gate.authorize_key('alice',pub(q))
        for kind in ['claim','refund']:
            cmd(kind+'ask','place',account='alice',symbol='RBASE/RQUOTE',side='sell',price=300_000,qty=2,client_order_id=kind+'ask')
            rr=cmd(kind+'bid','place',account='bob',symbol='RBASE/RQUOTE',side='buy',price=300_000,qty=2,client_order_id=kind+'bid')
            tid=next(x['trade_id'] for x in rr['events'] if x['type']=='trade')
            secret=secrets.token_bytes(32); now=max(int(time.time()),a.call('getblockchaininfo')['mediantime'],b.call('getblockchaininfo')['mediantime'])
            # Buyer funds the long quote leg before seller funds the short base leg.
            lb=b.lock('RQUOTE',600_000,secret,q,p,now+14400); la=a.lock('RBASE',1_000_000,secret,p,q,now+7200)
            t=Terms(tid,'RBASE/RQUOTE','bob','alice',h256(secret),la,lb)
            assert gate.process(t,ex,nodes)['state']=='reveal_window'; checks[kind+'_locks']=True
            if kind=='claim':
                for broken in [replace(t,base=replace(la,vout=99)),replace(t,base=replace(la,amount=la.amount-1)),replace(t,hashlock='00'*32)]:
                    try: funded(broken,nodes)
                    except Reject: pass
                    else: raise AssertionError('invalid proof accepted')
                try: funded(t,{'RBASE':a.call,'RQUOTE':a.call})
                except (Reject,RuntimeError): pass
                else: raise AssertionError('wrong chain accepted')
                bh=a.call('getrawtransaction',la.txid,True)['blockhash']
                a.call('invalidateblock',bh)
                try: gate.process(t,ex,nodes)
                except (Reject,RuntimeError): pass
                else: raise AssertionError('pre-settlement reorg accepted')
                assert ex.settlement_claim(tid)['status']=='pending'; checks['reorg_held_ledger']=True
                a.call('reconsiderblock',bh)
                x=a.spend(la,p,t.hashlock,secret); a.mine(2)
                assert gate.process(t,ex,nodes,x,None)['state']=='pending'
                y=b.spend(lb,q,t.hashlock,secret); b.mine(2)
            else:
                try: a.spend(la,q,t.hashlock)
                except RuntimeError as err: assert 'non-final' in str(err)
                else: raise AssertionError('premature refund accepted')
                for n in [a,b]:
                    n.call('setmocktime',now+15500); n.mine(12)
                x=a.spend(la,q,t.hashlock);a.mine(2)
                y=b.spend(lb,p,t.hashlock);b.mine(2)
            gate.close();gate=Gate(db)
            r=gate.process(t,ex,nodes,x,y)
            expected={'claim':'settled','refund':'refunded'}[kind]
            assert r['state']==expected and ex.settlement_claim(tid)['status']==expected
            before=ex.state_hash(); gate.process(t,ex,nodes,x,y);assert before==ex.state_hash()
            checks[kind+'_terminal']={'trade':tid,'state':expected,'base_spend':x,'quote_spend':y}
        checks['ledger_audit']=ex.audit()['ok'];checks['ledger_replay']=bool(ex.verify_replay())
        assert checks['ledger_audit'] and checks['ledger_replay']
        gate.close()
        return {'environment':'two isolated Bitcoin Core regtest instances; separate height-one anchors; native test coins only','version':a.call('getnetworkinfo')['subversion'],'checks':checks}
