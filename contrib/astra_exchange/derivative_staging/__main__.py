"""Private loopback derivatives staging: auth, risk, Core commitments, expiry and P&L."""
import argparse
import asyncio
from contextlib import asynccontextmanager
import json
from pathlib import Path
import secrets
import struct
import tempfile

from aiohttp import ClientSession, web
from api.gateway import BASE, Gateway, Key, compact, signature_headers
from api.risk_adapter import RiskInstrument
from api.server import app_for
from clob import Engine
from derivatives.risk import Contract, RiskEngine, RiskError, digest, require
from derivatives.store import SQLiteRiskBook
from derivatives.verified import apply_verified_price
from oracle import OracleError, canon, digest as proof_hash, quote_btc
from oracle.fixture_tools import key as fixture_key, registry, signed
from oracle.regtest import unpack
from settlement.regtest import Local

REF = 'XAU/g'
PERP, DATED = 'GOLD-PERP', 'GOLD-DATED'
MAKER, TAKER, UNFUNDED = 'maker', 'taker', 'unfunded'
CREDIT = 200_000
GENESIS_REGTEST = '0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206'

def need(ok, message):
    if not ok: raise AssertionError(message)

class Chain:
    """Private disposable node, no external RPC or P2P."""
    def __init__(self, node):
        need(node.call('getblockchaininfo')['chain'] == 'regtest', 'not regtest')
        self.node = node
        self.genesis = node.call('getblockhash',0)
        need(self.genesis == GENESIS_REGTEST, 'unexpected regtest genesis')
        self.registry = registry()
        self.registry_hash = proof_hash(canon(self.registry['versions'][0]))
    @property
    def mtp(self):
        return self.node.call('getblockchaininfo')['mediantime']
    def mine_to(self, ts):
        self.node.call('setmocktime',str(ts))
        self.node.mine(6)
        need(self.mtp == ts, f'unexpected parent MTP {self.mtp}; target {ts}')
    def anchor(self, pct):
        cutoff = self.mtp * 1_000_000
        proof = signed(fixture_key(), cutoff, [
            (1,10_000_000,1000,-2,cutoff),
            (98,(311_034_768*pct+99)//100,10_000,-5,cutoff)
        ])
        payload = b'QWOR\x01' + struct.pack('>H',len(proof)) + proof
        raw = self.node.call('createrawtransaction', [], [{'data':payload.hex()}])
        funded = self.node.call('fundrawtransaction',raw)['hex']
        tx = self.node.call('signrawtransactionwithwallet',funded)
        need(tx['complete'], 'unfunded fixture anchor')
        blockid = self.node.call('generateblock',self.node.address,[tx['hex']])['hash']
        self.node.mine(2)
        return blockid
    def committed(self, blockid):
        n=self.node
        if n.call('getblockhash',0) != self.genesis:
            raise RiskError('wrong chain genesis')
        block=n.call('getblock',blockid,2)
        if block['confirmations']<3 or n.call('getblockhash',block['height'])!=blockid:
            raise RiskError('anchor is not active and confirmed')
        round_us=n.call('getblockheader',block['previousblockhash'])['mediantime']*1_000_000
        matches=[]
        for tx in block['tx']:
            for out in tx['vout']:
                spk=out['scriptPubKey']
                code=spk['asm'].split()
                if spk['type']=='nulldata' and len(code)==2 and code[1].startswith('51574f5201'):
                    matches.append((tx['txid'],unpack(bytes.fromhex(code[1]))))
        if len(matches)!=1:
            raise RiskError('ambiguous or missing proof anchor')
        txid,proofs=matches[0]
        q=quote_btc(self.registry,height=block['height'],round_us=round_us,proofs=proofs,asset=REF)
        merkle=n.call('gettxoutproof',[txid],blockid)
        if n.call('verifytxoutproof',merkle)!=[txid]:
            raise RiskError('native transaction inclusion proof did not verify')
        return (proofs,q,{'block':blockid,'transaction':txid,'height':block['height'],
            'header_hex':n.call('getblockheader',blockid,False),
            'transaction_hex':n.call('getrawtransaction',txid,False,blockid),
            'merkle_proof_hex':merkle,'oracle_proof_hex':[x.hex() for x in proofs],
            'confirmations':block['confirmations'],'round_us':round_us,
            'price_sats':q['sats'],'registry_hash':q['registry_hash'],'quote_digest':digest(q),
            'proof_hashes':q['proof_hashes']})
    def apply(self, book, blockid, ts, *, expiry=False, impact=None):
        proofs, q, receipt=self.committed(blockid)
        # Validate against pre-pinned configuration, not digest carried by the transport.
        expected=self.registry_hash
        need(q['registry_hash']==expected,'unexpected pinned test registry')
        ack=apply_verified_price(book,registry=self.registry,height=receipt['height'],
            round_us=receipt['round_us'],proofs=proofs,ts=ts,expiry=expiry,impact=impact,
            expected_registry_hash=expected)
        need(digest(ack['verified_quote'])==receipt['quote_digest'],'quote digest mismatch')
        return ack['receipt'],receipt

class Clock:
    def __init__(self,start):
        self.seconds = start
    def __call__(self):
        return self.seconds*1000

@asynccontextmanager
async def serving(d,contracts,clock,keys):
    with Engine(d/'spot.sqlite') as spot:
        risks={ct.symbol:RiskInstrument(SQLiteRiskBook(d/f'{ct.symbol}.sqlite',ct,start)) for ct,start in contracts}
        gw=Gateway(spot,keys={k.kid:k for k in keys.values()},clock=clock,auth_db=d/'auth.sqlite',risks=risks)
        runner=web.AppRunner(app_for(gw))
        try:
            await runner.setup()
            site=web.TCPSite(runner,'127.0.0.1',0)
            await site.start()
            yield f'http://127.0.0.1:{runner.addresses[0][1]}'
        finally:
            await runner.cleanup()
            gw.close()
            for x in risks.values(): x.close()

class Trader:
    def __init__(self, session, url, keys, clock):
        self.http,self.url,self.keys,self.clock=session,url,keys,clock
        self.nonce=0
    def headers(self, who, method, path, body=b''):
        self.nonce+=1
        return signature_headers(self.keys[who],method,path,body,now=self.clock(),nonce=self.nonce)
    async def request(self, method, route, *, who=None, command=None, expect=200, code=None):
        path=BASE+route
        body=compact(command) if command is not None else b''
        headers={} if who is None else self.headers(who,method,path,body)
        if method=='POST': headers['Content-Type']='application/json'
        async with self.http.request(method,self.url+path,headers=headers,data=body,allow_redirects=False) as r:
            obj=await r.json()
            need(r.status==expect,f'{method} {route}: expected {expect}, got {r.status}, {obj}')
            if code: need(obj['error']['code']==code,f'wrong error: {obj}')
            return obj
    async def do(self,who,symbol,command,**kw):
        return await self.request('POST','derivatives/command?symbol='+symbol,who=who,command=command,**kw)
    async def acct(self,who,symbol):
        return await self.request('GET','derivatives/account?symbol='+symbol,who=who)
    async def match(self,symbol):
        sale={'op':'place','id':'opening-maker','order':'open-ask','side':'sell','qty':5,'price':100010,'post_only':True}
        take={'op':'place','id':'opening-taker','order':'open-bid','side':'buy','qty':2,'price':100020,'tif':'IOC'}
        result=await self.do(MAKER,symbol,sale)
        need(result['remaining']==5 and not result['fills'],'post only did not rest')
        before=await self.acct(MAKER,symbol)
        need(before['position']['initial_and_order_margin']>=50000,'reservation did not increase margin')
        ws_path=BASE+'ws/derivatives/private?symbol='+symbol+'&after='+str(before['cursor'])
        async with self.http.ws_connect(self.url+ws_path,headers=self.headers(MAKER,'GET',ws_path)) as ws:
            need(not (await ws.receive_json(timeout=5))['events'],'unexpected backfill')
            fill=await self.do(TAKER,symbol,take)
            page=await ws.receive_json(timeout=5)
            notices=[{'type':e['type'],'cursor':e['cursor']} for e in page['events']]
            need(any(e['type']=='fill' and e['qty']==2 and e['price']==100010 for e in page['events']),'no fill in private stream')
            need(TAKER not in json.dumps(page),'private stream leaks counterparty')
        need(fill['fills']==[{'qty':2,'price':100010}],'price-time fill mismatch')
        need(await self.do(TAKER,symbol,take)==fill,'trader retry changed receipt')
        after=await self.acct(MAKER,symbol)
        need(after['position']['position']==-2 and after['orders']['open-ask']['qty']==3,'partial fill/priority mismatch')
        poor=await self.do(UNFUNDED,symbol,dict(take,id='try-unfunded'),expect=422,code='derivative_rejected')
        need('margin' in poor['error']['message'],'unfunded order did not fail at margin')
        await self.do(TAKER,symbol,{'op':'funding','id':'fake-funding'},expect=403,code='operation_not_permitted')
        await self.do(TAKER,symbol,{'op':'expire','id':'fake-expiry'},expect=403,code='operation_not_permitted')
        return {'fill':fill,'signed_private_stream':notices,'resting_remainder':after['orders']['open-ask']['qty'],
                'reserved_margin_before_fill':before['position']['initial_and_order_margin'],'signed_unfunded_rejected':True}
    async def close_perp(self):
        await self.do(MAKER,PERP,{'op':'cancel','id':'cancel-open-ask','order':'open-ask'})
        buy={'op':'place','id':'closing-maker','order':'close-bid','side':'buy','qty':2,'price':101010,'post_only':True,'reduce_only':True}
        sell={'op':'place','id':'closing-taker','order':'close-ask','side':'sell','qty':2,'price':101010,'tif':'IOC','reduce_only':True}
        need((await self.do(MAKER,PERP,buy))['remaining']==2,'reduce-only maker did not rest')
        position=await self.do(TAKER,PERP,sell)
        need(position['fills']==[{'qty':2,'price':101010}],'reduce-only close mismatch')
        return position

async def run(bin_dir):
    keys={a:Key('stage-'+a,a,secrets.token_bytes(32),frozenset(('read','trade'))) for a in (MAKER,TAKER,UNFUNDED)}
    with tempfile.TemporaryDirectory(prefix='astra-derivative-stage-') as temp, Local(Path(temp)/'node',bin_dir) as node:
        d=Path(temp)
        chain=Chain(node)
        start=(chain.mtp//120+1)*120
        clock=Clock(start)
        contracts=[(Contract(PERP,REF,max_price_age=25,funding_interval=120,funding_grace=15,expiry_window=15),start),
            (Contract(DATED,REF,kind='dated',expiry=start+90,max_price_age=25,expiry_window=15,funding_grace=15),start)]
        perp,dated=[ct for ct,_ in contracts]
        chain.mine_to(start)
        first=chain.anchor(100)
        traces={}
        for ct,_ in contracts:
            with SQLiteRiskBook(d/f'{ct.symbol}.sqlite',ct,start) as b:
                for who in (MAKER,TAKER):
                    b.apply(dict(op='credit',id=f'fixture-{who}',account=who,sats=CREDIT,ts=start))
                b.apply(dict(op='credit',id='fixture-margin-insufficient',account=UNFUNDED,sats=1,ts=start))
                chain.apply(b,first,start)
        _,_,traces['opening']=chain.committed(first)
        async with ClientSession(trust_env=False) as http:
            async with serving(d,contracts,clock,keys) as url:
                t=Trader(http,url,keys,clock)
                first_markets=await t.request('GET','derivatives/instruments')
                need({x['contract']['symbol'] for x in first_markets['instruments']}=={PERP,DATED},'both contracts not listed')
                need(all(x['index']==100000 and x['proof_id']==traces['opening']['quote_digest'] and x['simulation_only'] for x in first_markets['instruments']),'committed index not visible')
                opening={s:await t.match(s) for s in (PERP,DATED)}
                clock.seconds=start+60
                cmd={'op':'place','id':'stale-test','order':'stale-order','side':'buy','qty':1,'price':100100,'tif':'IOC'}
                stale=await t.do(TAKER,PERP,cmd,expect=422,code='derivative_rejected')
                need('stale reference' in stale['error']['message'],'stale order accepted')
                clock.seconds=dated.expiry
                closed=await t.do(TAKER,DATED,dict(cmd,id='due-test'),expect=422,code='derivative_rejected')
                need('instrument closed' in closed['error']['message'],'dated book not halted at expiry')
                with SQLiteRiskBook(d/f'{DATED}.sqlite',dated,start) as b:
                    try: chain.apply(b,first,dated.expiry,expiry=True)
                    except (RiskError,OracleError): pass
                    else: raise AssertionError('wrong expiry round accepted')
                chain.mine_to(dated.expiry)
                expiry_block=chain.anchor(101)
                node.call('invalidateblock',expiry_block)
                try:chain.committed(expiry_block)
                except RiskError:pass
                else:raise AssertionError('disconnected oracle anchor accepted')
                node.call('reconsiderblock',expiry_block)
                with SQLiteRiskBook(d/f'{DATED}.sqlite',dated,start) as b:
                    expired,traces['expiry']=chain.apply(b,expiry_block,dated.expiry,expiry=True)
                need(expired['settlement_index']==101000 and expired['realized']=={MAKER:-1980,TAKER:1980},'expiry ledger contrast')
                due=await t.acct(TAKER,DATED)
                need(due['position']['position']==0 and due['position']['balance']==201980 and not due['orders'],'settlement not reachable through API')
                clock.seconds=start+120
                no_funding=await t.do(TAKER,PERP,dict(cmd,id='funding-boundary'),expect=422,code='derivative_rejected')
                need('stale reference' in no_funding['error']['message'],'untrusted funding continued')
                chain.mine_to(clock.seconds)
                funding_block=chain.anchor(101)
                with SQLiteRiskBook(d/f'{PERP}.sqlite',perp,start) as b:
                    chain.apply(b,funding_block,clock.seconds,impact=102010)
                    try:b.apply(dict(op='funding',id='wrong-round',boundary=clock.seconds+120,ts=clock.seconds))
                    except RiskError:pass
                    else:raise AssertionError('unexpected out-of-round funding')
                    boundary=await t.do(TAKER,PERP,dict(cmd,id='eligible-but-funding-pending'),expect=422,code='derivative_rejected')
                    need('funding boundary pending' in boundary['error']['message'],'perp ignored funding boundary')
                    funding=b.apply(dict(op='funding',id='scheduler-funding',boundary=clock.seconds,ts=clock.seconds))
                _,_,traces['funding']=chain.committed(funding_block)
                need(funding['transfers']=={MAKER:1010,TAKER:-1010},'funding does not balance')
                closing=await t.close_perp()
                final={}
                for s in (PERP,DATED):
                    final[s]={a:(await t.acct(a,s))['position'] for a in (MAKER,TAKER)}
                need(final[PERP][TAKER]['balance']==200990 and final[PERP][MAKER]['balance']==199010,'perp funding/close final')
                need(final[DATED][TAKER]['balance']==201980 and final[DATED][MAKER]['balance']==198020,'dated expiry final')
                cursors={}
                for s in (PERP,DATED):
                    e=await t.request('GET','derivatives/events?symbol='+s)
                    raw=json.dumps(e);need(MAKER not in raw and TAKER not in raw,'public feed leaked identities')
                    cursors[s]=e['next_cursor']
                spot=await t.request('GET','account',who=TAKER)
                need(spot['balances']=={},'synthetic derivative funds leaked to spot')
            async with serving(d,contracts,clock,keys) as url:
                t.url=url
                replay={}
                for ct,_ in contracts:
                    s=ct.symbol
                    r=await t.request('GET','derivatives/events?symbol='+s+'&after='+str(cursors[s]))
                    need(r['events']==[],'public stream cursor changed on restart')
                    for a in (MAKER,TAKER):
                        p=(await t.acct(a,s))['position']
                        need(p==final[s][a] and p['position']==0,'private account changed on restart')
                    with SQLiteRiskBook(d/f'{s}.sqlite',ct,start) as b:
                        h=b.state_hash();need(h==RiskEngine.replay(b.journal()).state_hash(),'different replay digest')
                        snapshot=b.snapshot()
                        need(sum(a['balance'] for a in snapshot['accounts'].values())+snapshot['insurance']==snapshot['total_credits']==2*CREDIT+1,'BTC collateral not conserved')
                        replay[s]=h
        return {'mode':'loopback only; synthetic collateral and publisher',
                'node':node.call('getnetworkinfo')['subversion'],'chain':'bitcoin-regtest','regtest_genesis':chain.genesis,
                'contract_start':start,'collateral_per_account_sats':CREDIT,'underfunded_test_seat_sats':1,'signed_order_auth':'HMAC-SHA256 with nonce; not transaction signatures',
                'opening':opening,'anchor_receipts':traces,'perpetual_funding':funding,'perpetual_reduce_only_close':closing,
                'dated_expiry':expired,'final_balances':{s:{a:p['balance'] for a,p in x.items()} for s,x in final.items()},
                'state_hashes_after_restart':replay,'guards':{'stale_order':422,'expiry_order':422,'perp_funding_pending':422,'trader_funding_and_expiry':403,'disconnected_anchor_refused_before_transition':True},
                'production':False,'native_derivative_consensus':False}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bitcoin-bin',required=True,type=Path,help='directory containing local Bitcoin Core 28.1 bitcoind and bitcoin-cli')
    args=p.parse_args()
    for f in ('bitcoind','bitcoin-cli'):
        if not (args.bitcoin_bin/f).is_file(): p.error(f'missing binary: {f}')
    print(json.dumps(asyncio.run(run(args.bitcoin_bin.resolve())),sort_keys=True,indent=2))

if __name__=='__main__': main()
