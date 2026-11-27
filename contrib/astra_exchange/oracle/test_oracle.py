import copy,json,pathlib,struct,subprocess,sys,unittest
from . import *
from .fixture_tools import *
from .state import OracleChain,equivocation
T=2_000_000_000
UP=pathlib.Path(__file__).parent/'fixtures'/'pyth-upstream-test.hex'
UKEY='74313a6525edf99936aa1477e94c72bc5cc617b21745f5f03296f3154461f214'
class Verification(unittest.TestCase):
    def q(self,proofs=None,reg=None,t=T,h=1):
        return quote_btc(reg if reg is not None else registry(),height=h,round_us=t,
                         proofs=proofs if proofs is not None else [stock_fixture(T)],asset='XAU/g')
    def test_upstream_signed_vector(self):
        raw=bytes.fromhex(UP.read_text())
        o=verify_proof(raw,[UKEY])
        self.assertEqual(o['feeds'],{2:{0:100000000}});self.assertEqual(o['publish_us'],1728479312975644)
        self.assertEqual(o['hash'],'3fa839e071c8063d269c1614890dbab273c55c8dd10f33d5c33c56e4f3277a2a')
        for i in (4,70,101,114,129):
            bad=bytearray(raw);bad[i]^=1
            with self.assertRaises(OracleError): verify_proof(bytes(bad),[UKEY])
    def test_upstream_not_trade_eligible(self):
        r=registry();r['versions'][0]['signers']=[UKEY]
        with self.assertRaises(Unavailable):self.q([bytes.fromhex(UP.read_text())],r)
    def test_exact_gold_and_rounding(self):
        r=self.q();self.assertEqual((r['numerator'],r['denominator'],r['sats'],r['low_sats'],r['high_sats']),(1,1000,100000,99986,100014))
    def test_empty_stale_and_future(self):
        for p,ts in (([],T),([stock_fixture(T)],T+5_000_001),([stock_fixture(T)],T-1)):
            with self.assertRaises(Unavailable):self.q(p,t=ts)
        self.assertEqual(self.q(t=T+5_000_000)['oldest_us'],T)
    def test_feed_timestamp_not_router_tick(self):
        x=signed(key(),T,[(1,10000,1,0,T),(98,10000,1,0,T-5_000_001)])
        with self.assertRaises(Unavailable):self.q([x])
    def test_skew(self):
        x=signed(key(),T,[(1,10000,1,0,T),(98,10000,1,0,T-1_000_001)])
        with self.assertRaises(Unavailable):self.q([x])
    def test_confidence_and_exponent(self):
        for p,c,e in ((100,2,0),(100,0,0),(-5,1,1),(100,1,-19)):
            with self.assertRaises(Unavailable):self.q([signed(key(),T,[(1,10000,1,0,T),(98,p,c,e,T)])])
    def test_quorum_is_not_relayer_count(self):
        r=registry([key(1),key(2)],2); a=stock_fixture(T); b=envelope(key(2),a[102:])
        with self.assertRaises(Unavailable):self.q([a,a],r)
        self.assertEqual(self.q([a,b],r),self.q([b,a,a],r))
    def test_provider_diversity_failclosed(self):
        r=registry();r['versions'][0]['required_providers']=2
        with self.assertRaises(OracleError):self.q(reg=r)
    def test_conflicting_same_tick(self):
        x=signed(key(),T,[(1,999999,1000,0,T)])
        with self.assertRaisesRegex(OracleError,'conflicting'):self.q([stock_fixture(T),x])
    def test_different_ticks_pick_latest(self):
        a,b=stock_fixture(T),stock_fixture(T-1000)
        self.assertEqual(self.q([b,a]),self.q([a]))
    def test_fallback_and_divergence(self):
        r=registry(); opts=r['versions'][0]['assets']['XAU/g'];opts.insert(0,{'from':'XAU/g','scale':[1,1],'legs':[[99,1]]})
        self.assertEqual(self.q(reg=r)['priority'],1)
        good=signed(key(),T,[(99,100000,1,-8,T)]);self.assertEqual(self.q([stock_fixture(T),good],r)['priority'],0)
        bad=signed(key(),T,[(99,105000,1,-8,T)])
        with self.assertRaisesRegex(Unavailable,'diverge'):self.q([stock_fixture(T),bad],r)
    def test_reject_unknown_key_bad_channel_or_cycle(self):
        with self.assertRaises(OracleError):self.q([envelope(key(2),stock_fixture(T)[102:])])
        with self.assertRaises(OracleError):self.q([signed(key(),T,[],2)])
        r=registry();r['versions'][0]['assets']['XAU/g'][0]['legs']=[[98,1],[98,-1],[1,-1]]
        with self.assertRaisesRegex(OracleError,'cyclic'):self.q(reg=r)
    def test_malformed_and_resource_caps(self):
        for x in (b'',b'PNAU'+bytes(128),stock_fixture(T)+b'z',stock_fixture(T)[:-1],bytes(66000)):
            with self.assertRaises(OracleError):self.q([x])
        with self.assertRaises(OracleError):self.q([stock_fixture(T)]*33)
        for payload in [stock_fixture(T)[102:]+b'?',struct.pack('<IQBBIBB',INNER,T,1,1,1,1,70)]:
            with self.assertRaises(OracleError):self.q([envelope(key(),payload)])
    def test_activation_and_reorg(self):
        r=registry();r2=copy.deepcopy(r);v2=copy.deepcopy(r2['versions'][0]);v2.update(activation_height=2,signers=[public(key(2))]);r2['versions'].append(v2)
        c=OracleChain('fork-a',r);kw={'prior_mtp_s':T//10**6,'assets':['XAU/g']}
        a=c.connect('1'*64,c.genesis,height=1,proofs=[stock_fixture(T)],authorized_registry=r2,**kw)
        with self.assertRaises(OracleError):c.connect('2'*64,'1'*64,height=2,proofs=[stock_fixture(T)],**kw)
        b=c.connect('2'*64,'1'*64,height=2,proofs=[envelope(key(2),stock_fixture(T)[102:])],**kw)
        self.assertNotEqual(a['quotes']['XAU/g']['registry_hash'],b['quotes']['XAU/g']['registry_hash'])
        c.disconnect('2'*64);c.disconnect('1'*64);self.assertEqual(c.registry,r)
        a2=c.connect('1'*64,c.genesis,height=1,proofs=[stock_fixture(T)],authorized_registry=r2,**kw)
        self.assertEqual(a,a2)
    def test_local_equivocation_offense(self):
        k=key();a={'chain':'a','purpose':'oracle-round/v1','round':1,'feed':98,'root':'0'*64}; b=dict(a,root='1'*64)
        sa,sb=(k.sign(b'BTC-HUB/OPERATOR/v1\0'+canon(i)) for i in (a,b))
        x=equivocation('a',public(k),a,sa,b,sb); self.assertEqual(x,equivocation('a',public(k),b,sb,a,sa))
        for domain,m,s in [('b',b,sb),('a',a,sa),('a',b,sa)]:
            with self.assertRaises(OracleError):equivocation(domain,public(k),a,sa,m,s)
    def test_governance_append_bound_to_domain_snapshot_and_height(self):
        from .state import registry_change
        r=registry();v=r['versions'][0];g=[key(7),key(8)];v.update(governance_keys=list(map(public,g)),governance_quorum=2)
        new=dict(v,activation_height=11,signers=[public(key(2))])
        body=b'BTC-HUB/REGISTRY/v1\0'+canon(['fork-1',digest(canon(r)),new])
        sigs={public(k):k.sign(body) for k in g}
        next_r=registry_change(r,new,chain_id='fork-1',height=8,approvals=sigs)
        self.assertEqual(next_r['versions'][-1],new)
        for domain,h,approvals in [('fork-2',8,sigs),('fork-1',10,sigs),('fork-1',8,{public(g[0]):sigs[public(g[0])]})]:
            with self.assertRaises(OracleError):registry_change(r,new,chain_id=domain,height=h,approvals=approvals)
    def test_replay_old_but_fresh_update_pauses(self):
        c=OracleChain('fork-a',registry());kw={'prior_mtp_s':T//10**6,'assets':['XAU/g']}
        c.connect('1'*64,c.genesis,height=1,proofs=[stock_fixture(T)],**kw)
        r=c.connect('2'*64,'1'*64,height=2,proofs=[stock_fixture(T-1)],**kw)
        self.assertEqual(r['quotes']['XAU/g']['reason'],'oracle observation rollback')
    def test_relayer_request_has_required_properties(self):
        from .relay import request_body
        b=request_body([98,1],T);self.assertEqual(b['priceFeedIds'],[1,98]);self.assertEqual(b['formats'],['solana'])
        self.assertFalse(b['parsed']);self.assertIn('feedUpdateTimestamp',b['properties'])
    def test_cli(self):
        p=subprocess.run([sys.executable,'-m','oracle','verify','--key',UKEY,'--hex-file',str(UP)],capture_output=True,text=True,cwd=UP.parents[2]);self.assertEqual(p.returncode,0,p.stderr);self.assertEqual(json.loads(p.stdout)['channel'],1)
if __name__=='__main__':unittest.main()
