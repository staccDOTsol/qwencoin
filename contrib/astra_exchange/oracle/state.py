"""Regtest application-chain hook; full-node ConnectBlock/DisconnectBlock integration is separate."""
import copy
from . import require, digest, canon, U64, integer, quote_btc, Unavailable, OracleError
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

def round_cutoff(prior_mtp_s, period_s):
    """Whole-second epochs determined by the parent chain median time, not a validator clock."""
    integer(prior_mtp_s, 1, 2**48, 'bad median time')
    integer(period_s, 1, 86400, 'bad epoch')
    return prior_mtp_s//period_s*period_s*10**6

class OracleChain:
    """Small reversible, fork-local decision journal. Caller supplies canonical block deltas.
    A full node must validate MTP/header lineage, governance/config authority and commit proofs.
    Domain separates one chain's receipts/actions from a proof that can itself travel between chains."""
    def __init__(self, chain_id, registry, period_s=1, genesis='0'*64):
        require(isinstance(chain_id,str) and 0 < len(chain_id) <= 96, 'invalid chain domain')
        self.chain_id = chain_id
        self.registry = copy.deepcopy(registry)
        self.period_s = period_s
        self.genesis = genesis
        self.stack = []
    def connect(self, block, parent, *, height, prior_mtp_s, proofs, assets, authorized_registry=None):
        require(parent == (self.stack[-1][0] if self.stack else self.genesis), 'wrong parent')
        require(type(block) is str and len(block)==64 and all(c in '0123456789abcdef' for c in block),'invalid block id')
        if self.stack:
            require(height == self.stack[-1][3]['height']+1, 'nonconsecutive height')
        cutoff = round_cutoff(prior_mtp_s,self.period_s)
        if self.stack: require(cutoff >= self.stack[-1][3]['round_us'], 'round reversal')
        require(isinstance(assets,(tuple,list)) and len(set(assets))==len(assets)<=64,'bad requested assets')
        v = self.registry if authorized_registry is None else copy.deepcopy(authorized_registry)
        if authorized_registry is not None:
            # Caller verifies governance transaction first. Only future activations are legal.
            old = self.registry['versions']
            new = v['versions']
            require(new[:len(old)] == old and len(new)==len(old)+1 and new[-1]['activation_height']>height, 'invalid registry append')
        q = {}
        for asset in sorted(assets):
            try: q[asset] = quote_btc(v,height=height,round_us=cutoff,proofs=proofs,asset=asset)
            except Unavailable as e: q[asset] = {'status':'paused','reason':str(e)}
        # Prevent accepting an older authenticated observation after a newer one was finalized.
        # Include the registry digest so a governance-approved feed redefinition is explicit.
        watermarks=dict(self.stack[-1][3]['feed_watermarks'] if self.stack else {})
        for asset,quote in q.items():
            if 'path' not in quote: continue
            advances={}
            for leg in quote['path']:
                key=quote['registry_hash']+':'+str(leg['feed'])
                seen=watermarks.get(key,[0,0])
                now=[leg['publish_us'],leg['feed_update_us']]
                if now[0]<seen[0] or now[1]<seen[1]:
                    q[asset]={'status':'paused','reason':'oracle observation rollback'}
                    break
                advances[key]=now
            else:watermarks.update(advances)
        row={'chain_id':self.chain_id,'block':block,'parent':parent,'height':height,'round_us':cutoff,
             'proof_hashes':sorted(set(digest(x) for x in proofs)), 'quotes':q, 'feed_watermarks':watermarks}
        row['state_hash']=digest(canon([self.stack[-1][3]['state_hash'] if self.stack else self.genesis,row]))
        self.stack.append((block,self.registry,tuple(proofs),row));self.registry=v
        return copy.deepcopy(row)
    def disconnect(self, block):
        require(self.stack and self.stack[-1][0]==block, 'can only undo canonical tip')
        _,self.registry,_,_=self.stack.pop()

def equivocation(domain, member_hex, msg_a, sig_a, msg_b, sig_b):
    """Evidence for two distinct oracle commitments within one local bonded operator obligation.
    Returns an idempotent offense key; does not slash merely for divergence or apply a bond spend."""
    require(isinstance(domain,str) and len(domain)<=96 and isinstance(member_hex,str),'invalid local signer')
    public=Ed25519PublicKey.from_public_bytes(bytes.fromhex(member_hex))
    for msg,sig in ((msg_a,sig_a),(msg_b,sig_b)):
        require(set(msg)=={'chain','purpose','round','feed','root'} and msg['chain']==domain and
                msg['purpose']=='oracle-round/v1','invalid commitment domain')
        integer(msg['round'],0,U64,'invalid commitment round')
        integer(msg['feed'],0,2**32-1,'invalid commitment feed')
        require(type(msg['root']) is str and len(msg['root'])==64 and all(x in '0123456789abcdef' for x in msg['root']),'invalid root')
        try: public.verify(sig,b'BTC-HUB/OPERATOR/v1\0'+canon(msg))
        except InvalidSignature as e: raise OracleError('invalid commitment signature') from e
    require(msg_a['round']==msg_b['round'] and msg_a['feed']==msg_b['feed'] and msg_a['root']!=msg_b['root'],
            'not an equivocation')
    return digest(canon([domain,'oracle-round/v1',member_hex,msg_a['round'],msg_a['feed']]))

def registry_change(old, new_policy, *, chain_id, height, approvals, minimum_delay=2):
    """Verify a height-delayed, m-of-n local governance appendix before passing it to connect.
    Governance keys come from the active snapshot, never the proposal, and cannot be self-added
    for this update. Every signatory endorses the same domain + complete policy."""
    from . import _snapshot
    active = _snapshot(old,height)
    minimum_delay=integer(minimum_delay,1,1_000_000,'invalid delay')
    actual_delay=max(minimum_delay,integer(active.get('governance_delay',2),1,1_000_000,'invalid governance delay'))
    require(isinstance(chain_id,str) and 1<=len(chain_id)<=96,'invalid governance domain')
    start=integer(new_policy['activation_height'],height+actual_delay,U64,'activation too soon')
    nxt=copy.deepcopy(old)
    require(len(nxt['versions'])<256 and start>nxt['versions'][-1]['activation_height'],'bad activation order')
    nxt['versions'].append(copy.deepcopy(new_policy)); _snapshot(nxt,start)
    gov=active.get('governance_keys',[])
    require(isinstance(gov,list) and 1<=len(gov)<=32 and len(gov)==len(set(gov)), 'missing current governance roots')
    quorum=integer(active['governance_quorum'],1,len(gov),'invalid governance threshold')
    body=b'BTC-HUB/REGISTRY/v1\0'+canon([chain_id,digest(canon(old)),new_policy])
    require(isinstance(approvals,dict) and quorum<=len(approvals)<=len(gov),'missing governance quorum')
    for identity,sig in approvals.items():
        require(identity in gov,'unknown governor')
        try: Ed25519PublicKey.from_public_bytes(bytes.fromhex(identity)).verify(sig,body)
        except (TypeError,ValueError,InvalidSignature) as e:raise OracleError('invalid governance signature') from e
    return nxt
