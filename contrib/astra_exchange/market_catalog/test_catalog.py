import json,unittest
from copy import deepcopy
from fractions import Fraction as F
from decimal import Decimal
from oracle.fixture_tools import registry,key,signed
from . import build_catalog,pair,pair_page,USD_SOURCE,BTC,QWEN,unpacked
T=2_000_000
LID='ab'*32
RAW={'ticker':'LANT','id':LID,'curves':{
    'btc':{'price':'0.294099104777941','blocks':0,'last_time':None},
    'qwen':{'price':'297.31474488629533','blocks':367,'last_time':T-86_400}},
    'implied':{'kind':'ceiling','sats_per_qwen':'98918.4390738562','last_curve_time':T-86_400}}
def oracle_inputs(skew=0):
    p=registry()
    v=p['versions'][0]
    v['feeds']['88']={'base':'ALPHA','quote':'USD'}
    v['feeds']['87']={'base':'BETA','quote':'USD'}
    v['assets'].update({'ALPHA':[{'from':'ALPHA','scale':[1,1],'legs':[[88,1],[1,-1]]}],
                        'BETA':[{'from':'BETA','scale':[1,1],'legs':[[87,1],[1,-1]]}]})
    # Timing separation requires individual approved paths, each to BTC.
    if skew:
        v['feeds']['88']['quote']='BTC';v['feeds']['87']['quote']='BTC'
        for i,k in ((88,'ALPHA'),(87,'BETA')):v['assets'][k][0]['legs']=[[i,1]]
        v['max_age_us']=120_000_000
    t=T*1_000_000
    rows=[(1,6000000,200,-2,t),(88,200000,20,-2,t),(87,500000,50,-2,t-skew)]
    proof=signed(key(),t,rows)
    return p,{'height':1,'round_us':t,'proofs':[proof],'spot_assets':['ALPHA','BETA'],'usd_feed_id':1}
def snap(**kw):return dict({'fun':[deepcopy(RAW)],'pools':{'pools':[]},'book':{'orders':[]},'otc':{'orders':[]},
             'swaps':{'swaps':[]},'superchain':{'chains':[{'ticker':'JUSTREACHABLE','live':True}] }},**kw)
class Catalog(unittest.TestCase):
    def test_current_shape_two_btc_candidates_no_quotes_or_depth_invented(self):
        c=build_catalog(snap(),as_of=T);x={r['symbol']:r for r in c['markets']}
        self.assertEqual(set(x),{'LANT/BTC','QWEN/BTC'})
        self.assertEqual(set(r['symbol'] for r in c['native_pairs']),{'LANT/BTC','LANT/QWEN','QWEN/BTC'})
        self.assertEqual(x['QWEN/BTC']['reference']['kind'],'fun-qwen-ceiling')
        self.assertEqual(unpacked(x['LANT/BTC']['reference']['price']),F('0.294099104777941')/10**8)
        self.assertEqual(x['LANT/BTC']['reference']['details']['basis'],'unmined launch terms')
        self.assertFalse(any(r['listed'] or r['active'] or r['route_executable'] or r['book']['bids'] or r['book']['asks'] for r in x.values()))
        self.assertFalse(any(v['ticker']=='JUSTREACHABLE' for v in c['assets'].values()))
        self.assertEqual(c['usd_status'],'unavailable');self.assertEqual(c['verified_pairs'],0)
        self.assertEqual(pair_page(c,verified_only=True)['pairs'],[])
        self.assertEqual(pair(c,'LANT','QWEN')['known_indicative']['kind'],'fun-mining-curve')
        self.assertEqual(pair(c,'QWEN','LANT')['known_indicative']['quote_unit'],'LANT')
    def test_known_launch_not_its_genesis(self):
        c=build_catalog(snap(coin_details={'LANT': {'id':'01'*32,'descriptor':{'genesis_hash':'ee'*32}}}),as_of=T)
        a=next(v for v in c['assets'].values() if v['ticker']=='LANT');self.assertIsNone(a['genesis']);self.assertEqual(a['launch_id'],LID)
        c=build_catalog(snap(coin_details={'LANT': {'id':LID,'descriptor':{'genesis_hash':'ee'*32}}}),as_of=T)
        self.assertEqual(next(v for v in c['assets'].values() if v['ticker']=='LANT')['genesis'],'ee'*32)
    def test_exact_verified_cross_inverse_and_pagination(self):
        r,o=oracle_inputs(); c=build_catalog({},as_of=T,oracle_registry=r,oracle_round=o)
        self.assertEqual(c['verified_pairs'],3)
        p=pair(c,'ALPHA','BETA')
        self.assertEqual(p['status'],'verified-reference')
        self.assertEqual(unpacked(p['reference']['price']),F(2,5))
        h=pair(c,'BETA','ALPHA')['reference']
        self.assertEqual(unpacked(h['price']),F(5,2))
        self.assertEqual(unpacked(h['lower']),1/unpacked(p['reference']['upper']))
        self.assertEqual(p['reference']['observed_at'],T)
        self.assertEqual(len(p['reference']['proof']),1)
        self.assertFalse(p['route_executable'])
        self.assertEqual(pair(c,'BTC','ALPHA')['status'],'verified-reference')
        ks=[];off=0
        while off is not None:
            pg=pair_page(c,offset=off,limit=1,verified_only=True)
            ks.extend((a['base']['ticker'], a['quote']['ticker']) for a in pg['pairs'])
            off=pg['next_offset']
        self.assertEqual(ks,[('ALPHA','BETA'),('ALPHA','BTC'),('BETA','BTC')])
    def test_skew_stale_and_reference_not_tradable(self):
        r,o=oracle_inputs(45_000_000);c=build_catalog({},as_of=T,oracle_registry=r,oracle_round=o)
        self.assertEqual(c['verified_pairs'],2)
        self.assertEqual(pair(c,'ALPHA','BETA')['reason'],'verified legs not concurrent')
        c=build_catalog({},as_of=T+600,oracle_registry=r,oracle_round=o)
        self.assertEqual(c['verified_pairs'],0)
        self.assertEqual(pair(c,'ALPHA','BETA')['reason'],'stale or future verified BTC leg')
        o['spot_assets']=[]
        c=build_catalog({},as_of=T,oracle_registry=r,oracle_round=o)
        self.assertEqual(c['verified_pairs'],0)
        self.assertEqual(c['markets'][0]['reference']['kind'],'verified-btc-reference')
    def test_usd_display_independent_from_btc_and_quote_unit(self):
        z={'source':USD_SOURCE,'price':'60.50','time':T,'trade_id':17}
        c=build_catalog(snap(usd=z),as_of=T)
        a=next(r for r in c['markets'] if r['symbol']=='LANT/BTC')
        self.assertEqual(unpacked(a['usd_display']['price']),unpacked(a['btc_display']['price'])*F('60.50'))
        self.assertEqual(a['quote']['denomination'],'BTC')
        self.assertEqual(a['usd_display']['assurance'],'indicative')
        self.assertNotEqual(a['usd_display']['details']['btc_reference_freshness'],'fresh')
        c=build_catalog(snap(usd=z),as_of=T+301);self.assertEqual(c['usd_status'],'stale-or-future')
        self.assertIsNone(c['markets'][0]['usd_display'])
        r,o=oracle_inputs();c=build_catalog({},as_of=T,oracle_registry=r,oracle_round=o)
        self.assertEqual(c['usd_rate']['assurance'],'verified')
        self.assertEqual(unpacked(c['usd_rate']['price']),F(60000))
        self.assertEqual(unpacked(c['markets'][0]['usd_display']['price']),F(2000))
    def test_pool_otc_reported_liquidity_and_atomic_book(self):
        l=RAW['id']
        s=snap(pools={'pools':[{'id':'pool-a','chain_a':'LANT','chain_b':'BTC','reserve_a':'20000','reserve_b':'0.013','ts':T}]},
               otc={'orders':[{'id':'otc-a','give_chain':'DOGE','get_chain':'BTC','give_amount':'3','get_amount':'1','ts':T}]},
               book={'orders':[{'id':'fun-a','give':l,'get':'btc:main','give_amount':10**8,'get_amount':4,'created':T,'remaining':4,'expiry':T+200}]},
               swaps={'swaps':[{'id':'swap-q','state':'QUOTED','in_chain':'QWEN','out_chain':'BTC','amount_in':'7','amount_out':'0.1','ts':T}]})
        c=build_catalog(s,as_of=T);x={r['symbol']:r for r in c['markets']}
        self.assertIn('DOGE/BTC',x);self.assertEqual(x['DOGE/BTC']['base']['identity'],'unresolved')
        refs=x['LANT/BTC']['references']
        self.assertEqual(next(x for x in refs if x['kind']=='fun-book-offer')['price_display'],'0.00000004')
        self.assertEqual(len(x['LANT/BTC']['references']),3)
        self.assertEqual(x['LANT/BTC']['liquidity'],'not-established')
        self.assertEqual(x['QWEN/BTC']['reference']['kind'],'swap-indicative')
        self.assertFalse(any(r['route_executable'] for r in c['markets']))
    def test_authoritative_listing_metadata_no_auto_setting_funds(self):
        c=build_catalog(snap(instruments={'instruments':[{'symbol':'LANT/BTC','base':'LANT','quote':'BTC','lot_size':10**8}]},
                             engine_books={'LANT/BTC':{'bids':[[5,7]],'asks':[],'cursor':81}}),as_of=T)
        l=next(x for x in c['markets'] if x['symbol']=='LANT/BTC')
        self.assertTrue(l['listed'] and l['active']);self.assertEqual(l['liquidity'],'book-observed')
        self.assertEqual(l['book']['bids'],1);self.assertFalse(l['route_executable'])
        self.assertEqual(next(x for x in l['references'] if x['kind']=='engine-bid')['price_display'],'0.00000005')
    def test_resist_malformed_numeric_and_ambiguous_identity(self):
        d=snap();d['fun'].append(dict(RAW,id='cd'*32));d['pools']['pools']=[
            {'chain_a':'LANT','chain_b':'BTC','reserve_a':4,'reserve_b':'1.3'},
            {'chain_a':'WHATEVER','chain_b':'BTC','reserve_a':'NaN','reserve_b':'1'}]
        c=build_catalog(d,as_of=T)
        self.assertIn('ambiguous symbol not joined: LANT',c['warnings'])
        self.assertNotIn('WHATEVER',str(c));self.assertEqual(len([a for a in c['assets'].values() if a['ticker']=='LANT']),2)
        with self.assertRaises(ValueError):pair(c,'LANT','BTC')
        self.assertEqual(json.dumps(c,sort_keys=True),json.dumps(build_catalog(d,as_of=T),sort_keys=True))
if __name__=='__main__':unittest.main()
