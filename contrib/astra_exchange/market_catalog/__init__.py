"""No-write BTC-first market discovery. No prices or liquidity are invented."""
from collections import defaultdict
from datetime import datetime, timezone
from decimal import Decimal, ROUND_DOWN, localcontext
from fractions import Fraction as F
import heapq,re

SATS=100_000_000; USD_MINOR=100
BTC_GENESIS='000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f'
QWEN_GENESIS='51ebb1f392844e411a0c52ba535773b0cb4a04cac6aede0d822249d5c6ce3cf5'
BTC='bitcoin:main:'+BTC_GENESIS; QWEN='qwen:main:'+QWEN_GENESIS
BASE={
    BTC:{'ticker':'BTC','chain':'bitcoin:main','genesis':BTC_GENESIS,'denomination':'BTC','decimals':8,'identity':'configured'},
    QWEN:{'ticker':'QWEN','chain':'qwen:main','genesis':QWEN_GENESIS,'denomination':'QWEN','decimals':8,'identity':'configured'},
}
TICKER=re.compile(r'[A-Z0-9][A-Z0-9._-]{0,47}\Z')
HEX=re.compile(r'[0-9a-f]{64}\Z')
SOURCES={'fun':'/fun/api/board','qwen':'/fun/api/qwen','book':'/fun/api/book',
         'pools':'/graph/pools.json','otc':'/graph/otc.json','swaps':'/graph/swaps.json',
         'superchain':'/graph/superchain.json','instruments':'/api/v1/instruments'}
USD_SOURCE='https://api.exchange.coinbase.com/products/BTC-USD/ticker'
def rat(v):
    if isinstance(v,bool) or v is None:raise ValueError('numeric value')
    if isinstance(v,F):return v
    txt=str(v)
    if len(txt)>180 or not re.fullmatch(r'[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[Ee][+-]?\d{1,2})?',txt):raise ValueError('bounded decimal required')
    return F(txt)
def pos(v):
    x=rat(v)
    if x<=0:raise ValueError('positive price required')
    return x
def packed(x):
    return {'numerator':str(x.numerator),'denominator':str(x.denominator)}
def unpacked(x):
    if not isinstance(x,dict) or not all(isinstance(x.get(k),(str,int)) and re.fullmatch(r'[0-9]{1,140}',str(x[k])) for k in ('numerator','denominator')):
        raise ValueError('canonical rational required')
    return pos(F(int(x['numerator']),int(x['denominator'])))
def dec(x,scale=16):
    with localcontext() as c:
        c.prec=300
        a=(Decimal(x.numerator)/Decimal(x.denominator)).quantize(Decimal(1).scaleb(-scale),rounding=ROUND_DOWN)
        s=format(a,'f').rstrip('0').rstrip('.') or '0'
        # A real, sub-UI-precision price isn't a zero price.
        return ('<0.'+'0'*(scale-1)+'1') if x>0 and a==0 else s
def epoch(t):
    if type(t) is int and 0 < t < 10**11:return t
    if isinstance(t,str):
        try:
            d=datetime.fromisoformat(t.replace('Z','+00:00'))
            if d.tzinfo:return epoch(int(d.timestamp()))
        except (ValueError,OverflowError):pass
    return None
def timestamp(now,t,limit):
    if t is None:return 'unknown'
    if t>now:return 'future'
    return 'fresh' if now-t<=limit else 'stale'
def docs(rows,k):
    if isinstance(rows,dict):rows=rows.get(k)
    return [v for v in rows[:3000] if isinstance(v,dict)] if isinstance(rows,list) else []
def inf(path, price, source, proof, at=None, cert='indicative', lo=None, hi=None, detail=None, quote_unit=None):
    return {'kind':path,'price':packed(price),'lower':packed(lo) if lo is not None else None,
            'upper':packed(hi) if hi is not None else None,'price_display':dec(price),'quote_unit':quote_unit,
            'source':source,'proof':proof,'observed_at':at,'assurance':cert,'details':detail or {}}
def inverse(d):
    q=dict(d);q['price']=packed(1/unpacked(d['price']));q['price_display']=dec(unpacked(q['price']));q['inverted']=True
    if d['lower'] and d['upper']:
        q['lower'],q['upper']=packed(1/unpacked(d['upper'])),packed(1/unpacked(d['lower']))
    return q

def _rate(snapshot, as_of, inputs, max_age):
    if inputs is not None and 'usd_feed_id' in inputs:
        # Same whitelist, proof bytes, quorum and signed feed time as BTC expressions.
        try:
            from oracle import _snapshot,_observations,Unavailable
            v=_snapshot(inputs['registry'],inputs['height']);feed=inputs['usd_feed_id']
            if v['feeds'][str(feed)]!={'base':'BTC','quote':'USD'}:raise ValueError('USD feed units')
            data, proofs=_observations(v,inputs['round_us'],inputs['proofs'])[feed]
            tick,at,p,e,c=data
            if tick > as_of*1_000_000+999_999:raise ValueError('future signed USD tick')
            z=F(10)**e
            out=inf('signed-usd-rate',p*z,'registered oracle BTC/USD',proofs,at//1_000_000,'verified',
                    (p-c)*z,(p+c)*z,{'feed':feed,'signed_publish_us':tick},'USD')
            out['freshness']=timestamp(as_of,out['observed_at'],max_age);return out
        except (KeyError,TypeError,ValueError,OverflowError):pass
    raw=snapshot.get('usd')
    if isinstance(raw,dict):
        try:
            if raw.get('source')!=USD_SOURCE: return None
            rate=inf('venue-usd-last',pos(raw['price']),USD_SOURCE,
                      {'venue_trade_id':str(raw.get('trade_id',''))[:60]},epoch(raw.get('time')),'indicative',
                      detail={'method':'Coinbase Exchange BTC/USD last print; presentation only'},quote_unit='USD')
            rate['freshness']=timestamp(as_of,rate['observed_at'],max_age);return rate
        except (KeyError,ValueError):pass
    return None

def build_catalog(snapshot, *, as_of, oracle_registry=None, oracle_round=None, assets=None,
                  max_spot_age=300, max_pair_skew=30, max_indicative_age=3600, max_usd_age=300):
    """snapshot maps source keys to actual GET payloads. Optional oracle_round is
    {height, round_us, proofs:[bytes,...], spot_assets:[approved asset ids], usd_feed_id}.
    An explicit oracle asset config is not a venue listing or execution permission.
    """
    if not isinstance(snapshot,dict) or epoch(as_of)!=as_of:raise ValueError('snapshot and deterministic as_of required')
    if not all(type(n) is int and 0<n<=86400 for n in (max_spot_age,max_pair_skew,max_indicative_age,max_usd_age)):
        raise ValueError('invalid freshness policy')
    identities={k:dict(v,asset_id=k) for k,v in BASE.items()}; aliases=defaultdict(set); pairrefs=defaultdict(list)
    status=defaultdict(dict);warnings=set();source_counts=defaultdict(int);fun_ids={}
    def register(key, obj, *names):
        identities[key]=dict(obj,asset_id=key)
        for alias in {*names,obj['ticker'],key}:aliases[alias].add(key)
    for key,obj in BASE.items():register(key,obj,*(['btc:main'] if key==BTC else ['qwen:main','QWC']))
    for k,v in sorted((assets or {}).items()):
        if (isinstance(v,dict) and isinstance(k,str) and len(k)<=180 and isinstance(v.get('ticker'),str)
                and len(v['ticker'])<=64 and k not in identities
                and type(v.get('decimals')) is int and 0<=v['decimals']<=18):
            nick=v.get('aliases',[]);register(k,{n:m for n,m in v.items() if n!='aliases'},
                *(s for s in nick if isinstance(s,str) and len(s)<=65))
    details=snapshot.get('coin_details') or {}
    fcoins=docs(snapshot.get('fun'),'coins')
    for c in fcoins:
        t,lid=c.get('ticker'),c.get('id')
        if not isinstance(t,str) or not TICKER.fullmatch(t) or not isinstance(lid,str) or not HEX.fullmatch(lid):
            warnings.add('ignored FUN row without explicit launch id');continue
        key='hashfun:launch:'+lid
        detail=details.get(t,{}) if isinstance(details,dict) else {}
        descriptor = detail.get('descriptor') or {} if isinstance(detail,dict) and detail.get('id')==lid else {}
        g=descriptor.get('genesis_hash') or descriptor.get('genesis') or c.get('genesis_hash')
        gen=g if isinstance(g,str) and HEX.fullmatch(g) else None
        obj={'ticker':t,'chain':'hashfun:launch','genesis':gen,'launch_id':lid,'denomination':t,'decimals':8,
             'identity':'launch-id','explorer':'/fun/c/'+t}
        register(key,obj,'hashfun:'+lid,lid);fun_ids[lid]=key
    def lookup(label, src, unresolved=True):
        if not isinstance(label,str) or len(label)>180:return None
        found=aliases.get(label)
        if found and len(found)==1:return next(iter(found))
        if found:
            warnings.add('ambiguous symbol not joined: '+label);return None
        if unresolved and TICKER.fullmatch(label):
            key='unresolved:'+src+':'+label
            identities.setdefault(key,{'asset_id':key,'ticker':label,'chain':None,'genesis':None,'denomination':label,'decimals':None,'identity':'unresolved'})
            warnings.add('priced symbol lacks canonical identity: '+label+' ('+src+')')
            return key
        return None
    def edge(a,b,item):
        if not a or not b or a==b:return
        item=dict(item,quote_unit=identities[b]['denomination'])
        lim=max_spot_age if item['assurance']=='verified' else max_indicative_age
        item['freshness']=timestamp(as_of,item['observed_at'],lim);pairrefs[a,b].append(item)
        source_counts[item['source']]+=1
    def canonical(a,b):
        return (a,b) if (b==BTC or (a!=BTC and a<b)) else (b,a)
    def source_edge(a,b,item):
        if a and b and a!=b:
            x,y=canonical(a,b);edge(x,y,item if (x,y)==(a,b) else inverse(item))
    for c in fcoins:
        lid=c.get('id')
        if not isinstance(lid,str) or lid not in fun_ids:continue
        a=fun_ids[lid];t=identities[a]['ticker'];curves=c.get('curves')
        if not isinstance(curves,dict):continue
        for k,b in [('btc',BTC),('qwen',QWEN)]:
            r=curves.get(k)
            if not isinstance(r,dict):continue
            try:
                pr=pos(r['price'])/SATS;blocks=r.get('blocks');at=epoch(r.get('last_time'))
                note={'launch_id':lid,'curve':k,'blocks':blocks,'graduated':c.get('graduated') is True,'trade':False,
                      'raw_sats_per_whole_base':dec(pr*SATS)}
                if at is None and blocks==0:note['basis']='unmined launch terms'
                source_edge(a,b,inf('fun-mining-curve',pr,SOURCES['fun'],{'launch_id':lid,'genesis':identities[a]['genesis']},at,detail=note))
            except (KeyError,ValueError):continue
        try:
            r=c.get('implied') or {};kind=r['kind']
            if kind in ('ceiling','floor','two-sided','starting-ratio','starting','genesis','initial'):
                source_edge(QWEN,BTC,inf('fun-qwen-'+kind,pos(r['sats_per_qwen'])/SATS,SOURCES['fun'],
                  {'launch_id':lid},epoch(r.get('last_curve_time')),
                  detail={'basis':'launch curve ratio, not a trade or independent oracle','via':t}))
        except (AttributeError,KeyError,ValueError):pass
    qr=snapshot.get('qwen')
    if isinstance(qr,dict) and qr.get('id')=='qwen:main':
        try:
            x=qr['implied'];pp=pos(x['sats_per_qwen'])/SATS
            ts=[epoch(z.get('last_curve_time')) for z in docs(x.get('each'),'each') if z.get('kind')=='two-sided']
            source_edge(QWEN,BTC,inf('fun-qwen-curve-median',pp,SOURCES['qwen'],{},min(ts) if ts and None not in ts else None))
        except (AttributeError,KeyError,ValueError,TypeError):pass
    for src,field in [('pools','pools'),('otc','orders'),('swaps','swaps')]:
        for r in docs(snapshot.get(src),field):
            try:
                if src=='pools':aa,bb,x,y=r['chain_a'],r['chain_b'],r['reserve_a'],r['reserve_b'];kind='pool-marginal';at=epoch(r.get('last_price_time') or r.get('ts'))
                elif src=='otc':aa,bb,x,y=r['give_chain'],r['get_chain'],r['give_amount'],r['get_amount'];kind='otc-offer';at=epoch(r.get('ts'))
                else:
                    if r.get('state') not in ('SETTLED','QUOTED','TAKER_LOCKED','MAKER_LOCKED'):continue
                    aa,bb,x,y=r['in_chain'],r['out_chain'],r['amount_in'],r['amount_out']
                    if r.get('state')=='SETTLED':kind='settlement-reported';at=epoch(r.get('settled_ts'))
                    else:kind='swap-indicative';at=epoch(r.get('ts') or r.get('created_ts'))
                p=pos(y)/pos(x)
                detail={'state':r.get('state'), 'tradability':'not independently verified'}
                if src=='pools':detail.update({'reported_reserve_a':packed(pos(x)),'reported_reserve_b':packed(pos(y))})
                source_edge(lookup(aa,src),lookup(bb,src),inf(kind,p,SOURCES[src],{'record_id':str(r.get('id',''))[:96]},
                       at,cert='reported',detail=detail))
            except (KeyError,ValueError):continue
    for r in docs(snapshot.get('book'),'orders'):
        try:
            a,b=lookup(r['give'],'funbook'),lookup(r['get'],'funbook')
            if not a or not b:continue
            da,db=identities[a].get('decimals'),identities[b].get('decimals')
            if da is None or db is None:continue
            p=pos(r['get_amount'])/pos(r['give_amount'])*F(10)**(da-db)
            remaining=pos(r['remaining'])
            source_edge(a,b,inf('fun-book-offer',p,SOURCES['book'],{'order_id':str(r.get('id',''))[:96]},
                      epoch(r.get('created') or r.get('opened') or r.get('ts')),cert='reported',
                      detail={'expires_at':epoch(r.get('expiry')),'remaining_atomic':packed(remaining)}))
        except (KeyError,ValueError):continue
    obs={}
    inputs=None
    if oracle_registry is not None and oracle_round is not None:
        from oracle import quote_btc, OracleError
        inputs=dict(oracle_round,registry=oracle_registry)
        spot_assets=set(oracle_round.get('spot_assets',[]))
        for name in sorted({a for v in oracle_registry.get('versions',[]) for a in v.get('assets',{})}):
            aid=lookup(name,'oracle',False)
            try:
                q=quote_btc(oracle_registry,height=inputs['height'],round_us=inputs['round_us'],proofs=inputs['proofs'],asset=name)
                if inputs['round_us']>as_of*1_000_000+999_999:raise ValueError('future oracle round')
                if not aid:
                    # Registry reference identity is exact and namespaced. It is not a presumed chain asset.
                    aid='reference:'+name
                    register(aid,{'ticker':name,'chain':None,'genesis':None,'denomination':name,'decimals':0,
                                  'identity':'oracle-reference'},name)
                spot=name in spot_assets or aid in spot_assets
                exact=F(q['numerator'],q['denominator'])
                lo=hi=exact
                for leg in q['path']:
                    p,c=leg['price'],leg['confidence']
                    if leg['direction']==1:lo*=F(p-c,p);hi*=F(p+c,p)
                    else:lo*=F(p,p+c);hi*=F(p,p-c)
                d=inf('verified-btc-spot' if spot else 'verified-btc-reference',exact,'registered oracle',
                  q['proof_hashes'],q['oldest_us']//1_000_000,'verified',
                  lo,hi,
                  {'route':q['path'],'height':q['height'],'registry_hash':q['registry_hash'],
                   'oldest_us':q['oldest_us'],'newest_us':q['newest_us']})
                if aid!=BTC:source_edge(aid,BTC,d)
                if spot and aid!=BTC:obs[aid]=dict(d,freshness=timestamp(as_of,d['observed_at'],max_spot_age))
            except (OracleError,ValueError,KeyError):warnings.add('approved oracle route unavailable: '+name)
    for r in docs(snapshot.get('instruments'),'instruments'):
        try:
            a=lookup(r['base'],'engine');b=lookup(r['quote'],'engine')
            if not a or not b or a==b:continue
            key=canonical(a,b); listed=r.get('state','open') not in ('expired','closed','disabled')
            status[key]={'listed':listed,'symbol':r.get('symbol'),'active':listed and r.get('state','open')=='open',
                         'bids':0,'asks':0,'route_executable':False,'liquidity':'unknown'}
            # Engine book is opt-in via pinned symbol-> metadata input, never inferred from oracle/venues.
            bk=(snapshot.get('engine_books') or {}).get(r.get('symbol'))
            if isinstance(bk,dict):
                sizes=[len([l for l in bk.get(s,[]) if isinstance(l,list) and len(l)==2 and all(type(z) is int and z>0 for z in l)]) for s in ('bids','asks')]
                status[key].update({'bids':sizes[0],'asks':sizes[1],'liquidity':'book-observed' if any(sizes) else 'empty'})
                m=r.get('price_units')
                da,db=identities[a].get('decimals'),identities[b].get('decimals')
                if isinstance(m,dict):factor=unpacked(m)
                elif all(type(x) is int for x in (da,db,r.get('lot_size'))) and r['lot_size']>0:
                    factor=F(10)**(da-db)/r['lot_size']
                else:factor=None
                if factor is not None:
                    for side in ('bids','asks'):
                        if bk.get(side):
                            level=bk[side][0]
                            if isinstance(level,list) and len(level)==2 and all(type(z) is int and z>0 for z in level):
                                source_edge(a,b,inf('engine-'+side[:-1],level[0]*factor,SOURCES['instruments'],
                                  {'cursor':str(bk.get('cursor',''))[:60]},epoch(bk.get('at')),cert='reported'))
        except (KeyError,TypeError,ValueError):continue
    return _final(snapshot,as_of,identities,pairrefs,status,obs,inputs,source_counts,warnings,max_pair_skew,max_usd_age)

def _rank(r):
    return (0 if r['assurance']=='verified' else 1 if r['assurance']=='reported' else 2,
            0 if r['freshness']=='fresh' else 1,
            -(r['observed_at'] or 0),r['kind'],str(r['proof']))

def _presentation(quote, fx):
    if not quote or not fx or fx.get('freshness')!='fresh':return None
    price=unpacked(quote['price'])*unpacked(fx['price'])
    proof={'btc_reference':quote['proof'],'btc_usd':fx['proof']}
    ages=[x for x in [quote['observed_at'],fx['observed_at']] if x is not None]
    lo=hi=None
    if all(x.get('lower') and x.get('upper') for x in (quote,fx)):
        lo=unpacked(quote['lower'])*unpacked(fx['lower']);hi=unpacked(quote['upper'])*unpacked(fx['upper'])
    a='verified' if all(x.get('assurance')=='verified' and x.get('freshness')=='fresh' for x in (quote,fx)) else 'indicative'
    return inf('usd-presentation-only',price,fx['source'],proof,min(ages) if len(ages)==2 else None,a,lo,hi,
               {'btc_reference_kind':quote['kind'],'btc_reference_at':quote['observed_at'],'btc_reference_freshness':quote['freshness'],
                'btc_usd_kind':fx['kind'],'btc_usd_at':fx['observed_at'],'btc_usd_freshness':fx['freshness']},'USD')

def _final(snapshot,as_of,identities,pairrefs,status,obs,inputs,source_counts,warnings,max_pair_skew,max_usd_age):
    fx=_rate(snapshot,as_of,inputs,max_usd_age)
    markets=[]; native=[]; spot={}
    for a,b in sorted(set(pairrefs)|set(status)):
        sa,sb=identities[a],identities[b]; refs=sorted(pairrefs[a,b],key=_rank)
        px=refs[0] if refs else None
        engine=status.get((a,b),{})
        listed=bool(engine.get('listed'))
        # Current v8 pools, signed OTC and even matching state don't jointly prove spendable settlement liquidity.
        row={'market_id':a+'/'+b,'symbol':sa['ticker']+'/'+sb['ticker'],'base':sa,'quote':sb,
             'status':'listed' if listed else 'reference-only','listed':listed,'active':engine.get('active',False),
             'liquidity':engine.get('liquidity','not-established'),'route_executable':engine.get('route_executable',False),
             'book':{'bids':engine.get('bids',0),'asks':engine.get('asks',0),'symbol':engine.get('symbol')},
             'reference':px,'references':refs}
        if b==BTC:
            row['btc_display']=px
            row['usd_display']=_presentation(px,fx)
            markets.append(row)
            if a in obs:spot[a]=obs[a]
        native.append(row)
    eligible=sorted(a for a in spot if spot[a]['freshness']=='fresh')
    general=sorted(a for a in set(spot)|{r['base']['asset_id'] for r in markets}|{r['quote']['asset_id'] for r in native if r['quote']['asset_id']!=BTC}
                  |{r['base']['asset_id'] for r in native})
    eligible_ticks=sorted((spot[a]['details']['newest_us'],spot[a]['details']['oldest_us']) for a in eligible)
    verified_pairs=len(eligible_ticks)
    earlier=[]
    for newest,oldest in eligible_ticks:
        cutoff=newest-max_pair_skew*1_000_000
        while earlier and earlier[0]<cutoff:heapq.heappop(earlier)
        if oldest>=cutoff:
            verified_pairs+=len(earlier);heapq.heappush(earlier,oldest)
    r=snapshot.get('superchain')
    radar_count=len(docs(r,'chains'))
    source_state={}
    for key,path in SOURCES.items():
        if key not in snapshot:continue
        val=snapshot[key]
        source_state[key]={'endpoint':path,'observations':source_counts[path],
          'snapshot_at':epoch(val.get('updated') or val.get('now')) if isinstance(val,dict) else None}
    return {'schema':'btc-spot-catalog/1','as_of':as_of,'display_currency':'USD','anchor':BTC,
            'markets':markets,'native_pairs':native,'assets':{k:identities[k] for k in sorted(set(general)|{BTC})},
            'verified_spot_btc':spot,'pair_universe':general+[BTC],'verified_pairs':verified_pairs,
            'max_pair_skew_us':max_pair_skew*1_000_000,'usd_rate':fx,
            'usd_status':'available' if fx and fx.get('freshness')=='fresh' else ('stale-or-future' if fx else 'unavailable'),
            'sources':source_state,'radar_count':radar_count,'warnings':sorted(warnings)}

def _select(catalog,asset):
    if asset in catalog['assets']:return asset
    ids=[k for k,a in catalog['assets'].items() if asset in (a['ticker'],a.get('denomination'))]
    if len(ids)!=1:raise ValueError('unknown or ambiguous catalog asset')
    return ids[0]

def pair(catalog,base,quote):
    """Every current verified spot pair can be addressed in either orientation."""
    a,b=_select(catalog,base),_select(catalog,quote)
    if a==b:raise ValueError('pair assets identical')
    rmap=catalog['verified_spot_btc']
    r,s=rmap.get(a),rmap.get(b)
    row=next((x for x in catalog['native_pairs'] if {x['base']['asset_id'],x['quote']['asset_id']}=={a,b}),None)
    lookup={x['base']['asset_id']:x for x in catalog['markets']}
    fx=catalog['usd_rate']
    known=(row or {}).get('reference')
    if known and row['base']['asset_id']!=a:known=dict(inverse(known),quote_unit=catalog['assets'][b]['denomination'])
    result={'base':catalog['assets'][a],'quote':catalog['assets'][b],
            'base_usd_display':(lookup.get(a) or {}).get('usd_display') if a!=BTC else fx,
            'quote_usd_display':(lookup.get(b) or {}).get('usd_display') if b!=BTC else fx,
            'status':'unavailable','reason':'missing verified BTC spot leg','reference':None,
            'route_executable':bool(row and row['route_executable']),'listed':bool(row and row['listed']),
            'known_reference':known,'known_indicative':known if known and known['assurance']!='verified' else None}
    if (a!=BTC and not r) or (b!=BTC and not s):
        if result['known_indicative'] or any((lookup.get(x) or {}).get('reference') for x in (a,b)):
            result['reason']='one or both BTC legs do not have a verified spot price'
        return result
    if any(x and x['freshness']!='fresh' for x in (r,s)):
        result['reason']='stale or future verified BTC leg';return result
    if r and s and (max(r['details']['newest_us'],s['details']['newest_us'])-min(r['details']['oldest_us'],s['details']['oldest_us'])>catalog['max_pair_skew_us']):
        result['reason']='verified legs not concurrent';return result
    if s is None:ref=r
    elif r is None:ref=inverse(s)
    else:
        x,y=unpacked(r['price']),unpacked(s['price'])
        ref=inf('verified-btc-cross',x/y,'BTC-hub derived',
                sorted(set(r['proof'])|set(s['proof'])),min(r['observed_at'],s['observed_at']),'verified',
                unpacked(r['lower'])/unpacked(s['upper']),unpacked(r['upper'])/unpacked(s['lower']),
                {'base_btc_leg':r,'quote_btc_leg':s})
    ref=dict(ref,quote_unit=catalog['assets'][b]['denomination'],freshness='fresh')
    result.update({'status':'verified-reference','reason':None,'reference':ref})
    return result

def pair_page(catalog,*,offset=0,limit=50,verified_only=False):
    """Stable upper-triangle paging with bounded emitted rows. BTC as other leg appears last."""
    if type(offset) is not int or type(limit) is not int or offset<0 or not 1<=limit<=100:
        raise ValueError('invalid pair page')
    keys=catalog['pair_universe']
    if verified_only:keys=[k for k in keys if k==BTC or (catalog['verified_spot_btc'].get(k) or {}).get('freshness')=='fresh']
    n=len(keys); total=n*(n-1)//2
    out=[]; raw_offset=offset; i=0
    # Skip completed rows before evaluating requested pairs.
    while i<n-1 and offset>=n-i-1:
        offset-=n-i-1;i+=1
    j=i+1+offset
    while i<n-1 and len(out)<limit:
        t=pair(catalog,keys[i],keys[j]);raw_offset+=1
        if not verified_only or t['status']=='verified-reference':out.append(t)
        j+=1
        if j>=n:i+=1;j=i+1
    return {'pairs':out,'next_offset':raw_offset if raw_offset<total else None,
            'verified_only':bool(verified_only),'candidate_count':total,'verified_count':catalog['verified_pairs']}
