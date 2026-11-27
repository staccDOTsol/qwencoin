"""Integration with the checkout's actual v8 HTTP handlers. Regtest signatures use SHA256 via hashlib, not qwork weights."""
import argparse, hashlib, importlib.util, json, os, subprocess, sys, tempfile, threading, time, unittest
from pathlib import Path
from types import SimpleNamespace
from urllib.request import urlopen,Request
from unittest.mock import patch
from .gate import Reject
from .venues import canonical_otc, quote_otc, quote_pool

def checkout():
    return Path(os.environ.get("ASTRA_V8_ROOT", Path(__file__).resolve().parents[1]/".inputs"/"v8"))

def run_v8(root):
    # run standalone in its own Python process so the original v8 'fun' module never masks the new FUN package.
    import http.server
    sys.path[:0]=[str(root/'tools'),str(root),str(root/'vendor')]
    import web, superchain as sc
    from graph import covenant as cov
    from test_framework import key
    from settlement.gate import script
    import lp_solver
    now=int(time.time()); sec=b'\x00'*31+b'\x09'; maker=key.compute_xonly_pubkey(sec)[0].hex()
    buyer=b'\x00'*31+b'\x10'; taker=key.compute_xonly_pubkey(buyer)[0].hex()
    # The upstream protocol signs the raw canonical message. The lightweight test hashes
    # with standard SHA256. It does not claim to test the separately shipped model hash runtime.
    with tempfile.TemporaryDirectory() as tmp,patch.dict(os.environ,{'QWEN_RUN':tmp}),patch.object(key,'hashlib',hashlib):
        class H(web.Handler): graph=SimpleNamespace(snap={})
        srv=http.server.ThreadingHTTPServer(('127.0.0.1',0),H)
        threading.Thread(target=srv.serve_forever,daemon=True).start()
        def http(path,obj=None):
            req=Request('http://127.0.0.1:'+str(srv.server_port)+path,headers={'Content-Type':'application/json'},data=None if obj is None else json.dumps(obj).encode())
            with urlopen(req,timeout=5) as r: return json.load(r)
        try:
            a={'maker':maker,'give_chain':'RBASE','give_amount':'0.02','get_chain':'RQUOTE','get_amount':'0.01','timelock_hrs':4,'contact':'','ts':now}
            assert canonical_otc(a)==sc.otc_canonical_msg(a)
            a['sig']=cov.sign(sec,canonical_otc(a)).hex()
            stored=http('/graph/otc',a)
            record=http('/graph/otc.json')['orders'][0]
            quote=quote_otc(record,now,cov.verify,'RQUOTE','RBASE'); assert quote['id']==stored['id'] and quote['receive_atoms']==2_000_000
            for modified,tm in [({**record,'give_amount':'0.03'},now),(record,now+301)]:
                with unittest.TestCase().assertRaises(Reject): quote_otc(modified,tm,cov.verify,'RQUOTE','RBASE')
            pool={'creator':maker,'chain_a':'RQUOTE','chain_b':'RBASE','reserve_a':'1.5','reserve_b':'4','reserve_a_str':'1.5','reserve_b_str':'4','fee_bps':30,'lp_ticker':'RLP','ts':now}
            pool['sig']=cov.sign(sec,sc.pool_canonical_msg(pool)).hex()
            created=http('/graph/pools',pool);row=http('/graph/pools.json')['pools'][0]
            q=quote_pool(row,'A_TO_B',1_000_000);assert q['id']==created['id']
            h='34'*32; intent={'taker':taker,'pool_id':row['id'],'direction':'A_TO_B','amount_in':'0.01','amount_in_str':'0.01','hashlock':h,'timelock_a':now+14400,'timelock_b':now+7200,'ts':now}
            intent['sig']=cov.sign(buyer,sc.swap_open_canonical_msg(intent)).hex()
            sw=http('/graph/swaps',intent); assert sw['state']=='QUOTED' and int(sw['amount_out']*1e8)==q['receive_atoms']
            assert http('/graph/swaps.json')['swaps'][0]['id']==sw['id']
            assert script(h,'02'+maker,'02'+taker,now+14400)==lp_solver.build_htlc_script(h,maker,taker,now+14400)
            return {'v8_http':['POST /graph/otc','GET /graph/otc.json','POST /graph/pools','GET /graph/pools.json','POST /graph/swaps','GET /graph/swaps.json'],
                'amm_hedge_intent':sw['state'],'amm_output_atoms':q['receive_atoms'],'otc_signature':'verified locally','otc_output_atoms':quote['receive_atoms'],
                'tampered_and_stale_otc_rejected':True,'v8_script_bytes_match':True,'funded_hedge':False}
        finally: srv.shutdown();srv.server_close()

class VenuesTest(unittest.TestCase):
    def test_v8(self):
        root=checkout()
        if not (root/'tools'/'superchain.py').is_file(): self.skipTest('set ASTRA_V8_ROOT to pinned v8 for HTTP integration')
        out=subprocess.check_output([sys.executable,'-m','settlement.test_venues','--standalone',str(root)],timeout=60)
        self.assertTrue(json.loads(out)['v8_script_bytes_match'])
    def test_quote_guards(self):
        pool={'id':'p','chain_a':'RA','chain_b':'RB','reserve_a':'2','reserve_b':'1','fee_bps':25}
        self.assertLess(quote_pool(pool,'A_TO_B',10_000)['receive_atoms'],5000)
        with self.assertRaises(Reject): quote_pool(pool,'A_TO_B',10_000,min_out=5000)
        with self.assertRaises(Reject): quote_pool(pool,'B_TO_A',True)
        with self.assertRaises(Reject): quote_pool({**pool,'reserve_a':'2.000000001'},'B_TO_A',10_000)
if __name__=='__main__':
    if sys.argv[1:2]==['--standalone']:print(json.dumps(run_v8(Path(sys.argv[2]).resolve()),indent=2))
    else:unittest.main()
