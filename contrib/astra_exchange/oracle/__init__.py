"""Deterministic BTC-reference prototype (no network, private keys or implied trust anchors)."""
import hashlib
import json
import struct
from collections import defaultdict
from fractions import Fraction as F
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

class OracleError(ValueError):
    """The block input or configured reference is not usable."""
class Unavailable(OracleError):
    """Insufficient fresh or consistent evidence; pause the dependent action."""

def require(ok, why):
    if not ok:
        raise OracleError(why)

def canon(o):
    return json.dumps(o, separators=(',', ':'), sort_keys=True, ensure_ascii=True, allow_nan=False).encode()

def digest(b):
    return hashlib.sha256(b).hexdigest()

def integer(n, lo, hi, why):
    require(type(n) is int and lo <= n <= hi, why)
    return n

U64 = (1 << 64) - 1
SATS = 100_000_000
MAGIC = bytes.fromhex('b9011a82')
INNER = 2479346549
# Strict supported property subset. A change in semantics needs a new adapter version.
PROPS = {0:'q', 1:'q', 2:'q', 3:'H', 4:'h', 5:'Q', 10:'q', 11:'Q'}
class Reader:
    def __init__(self, b):
        self.b, self.i = b, 0
    def get(self, fmt):
        s = struct.Struct('<' + fmt)
        require(self.i + s.size <= len(self.b), 'truncated oracle payload')
        v = s.unpack_from(self.b, self.i)
        self.i += s.size
        return v[0] if len(v) == 1 else v

def verify_proof(raw, trusted_signers):
    """Verify direct Pyth Pro Solana-format bytes. This is NOT the Hermes accumulator format.
    Snapshot of trusted public keys must come from independently authorized configuration.
    The result can include incomplete feeds; quote_btc separately enforces the policy."""
    require(type(raw) is bytes and 102 < len(raw) <= 65_637, 'invalid proof length')
    require(raw[:4] == MAGIC, 'unsupported oracle proof format')
    require(int.from_bytes(raw[100:102], 'little') == len(raw) - 102, 'length mismatch')
    key, payload = raw[68:100], raw[102:]
    require(key.hex() in trusted_signers, 'unexpected oracle signer')
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(raw[4:68], payload)
    except (ValueError, InvalidSignature) as e:
        raise OracleError('invalid oracle signature') from e
    rd = Reader(payload)
    magic, tick, channel, count = rd.get('IQBB')
    require(magic == INNER and tick > 0 and 1 <= channel <= 4 and 1 <= count <= 32, 'invalid payload header')
    feeds = {}
    for _ in range(count):
        fid, n = rd.get('IB')
        require(fid not in feeds and 1 <= n <= 13, 'duplicate feed or invalid property count')
        props = {}
        for _ in range(n):
            p = rd.get('B')
            require(p not in props, 'duplicate feed property')
            if p == 12:
                has_value = rd.get('B')
                require(has_value in (0, 1), 'invalid optional timestamp')
                props[p] = rd.get('Q') if has_value else None
            else:
                require(p in PROPS, 'unsupported feed property')
                props[p] = rd.get(PROPS[p])
        feeds[fid] = props
    require(rd.i == len(payload), 'trailing payload')
    return {'signer':key.hex(), 'publish_us':tick, 'channel':channel, 'feeds':feeds, 'hash':digest(raw)}

def _snapshot(registry, height):
    integer(height, 0, U64, 'invalid height')
    require(type(registry) is dict and registry.get('format') == 'btc-oracle/1','invalid registry format')
    vs = registry.get('versions')
    require(type(vs) is list and 1 <= len(vs) <= 256, 'invalid registry versions')
    heights = [integer(v['activation_height'], 0, U64, 'invalid activation height') for v in vs]
    require(heights == sorted(set(heights)), 'unordered or repeated activation height')
    active = [v for v in vs if v['activation_height'] <= height]
    if not active: raise Unavailable('no active oracle registry')
    v = active[-1]
    require(v.get('adapter') == 'pyth-pro-ed25519-v1', 'unsupported adapter version')
    keys = v['signers']
    require(type(keys) is list and 1 <= len(keys) <= 32 and len(set(keys)) == len(keys), 'invalid signer set')
    require(all(isinstance(k,str) and len(k)==64 and all(c in '0123456789abcdef' for c in k) for k in keys), 'invalid signer encoding')
    integer(v['quorum'], 1, len(keys), 'invalid signer quorum')
    integer(v['channel'], 1, 4, 'invalid channel')
    integer(v['max_age_us'], 1, 604800*10**6, 'invalid max age')
    integer(v['max_skew_us'], 0, v['max_age_us'], 'invalid max skew')
    for k in ('max_conf_bps','max_divergence_bps'): integer(v[k], 0, 9999, 'invalid bps limit')
    require(v.get('required_providers',1) == 1, 'this adapter provides only one independent provider')
    return v

def _observations(v, round_us, proofs):
    require(isinstance(proofs,(tuple,list)) and len(proofs) <= 32, 'too many proofs')
    require(all(type(b) is bytes for b in proofs) and sum(map(len,proofs)) <= 524288, 'invalid proof budget')
    observations = defaultdict(dict)
    signed = {}
    for raw in sorted(set(proofs)):
        o = verify_proof(raw, v['signers'])
        require(o['channel'] == v['channel'], 'unregistered channel')
        tick = o['publish_us']
        for fid, props in o['feeds'].items():
            if str(fid) not in v['feeds']: continue
            if not all(x in props for x in (0,4,5,12)): continue
            p, e, c, t = (props[x] for x in (0,4,5,12))
            if t is None or not (0 < t <= tick <= round_us) or round_us-t > v['max_age_us']: continue
            if not (-18 <= e <= 18 and p > c > 0 and c*10000 <= p*v['max_conf_bps']): continue
            data = (tick,t,p,e,c)
            key = (fid,o['signer'],tick)
            require(key not in signed or signed[key] == data, 'conflicting signed observation')
            signed[key] = data
            choices = observations[(fid,data)]
            # Identical facts may be carried in more than one signed message.
            choices[o['signer']] = min(o['hash'], choices.get(o['signer'], o['hash']))
    by_feed = defaultdict(list)
    for (fid,data), voters in observations.items():
        if len(voters) >= v['quorum']:
            by_feed[fid].append((data,sorted(voters.values())))
    latest = {}
    for fid, options in by_feed.items():
        when = max(opt[0][0] for opt in options)
        tops = [opt for opt in options if opt[0][0] == when]
        if len(tops) != 1: raise Unavailable('divergent quorum observations')
        latest[fid] = tops[0]
    return latest

def _path(v, asset, route, obs):
    base = route['from']
    a,b = route['scale']
    scale = F(integer(a,1,10**18,'bad scale'),integer(b,1,10**18,'bad scale'))
    rates = [scale,scale,scale]; seen = {base}; times, hashes, legs = [], set(), []
    edge = route['legs']
    require(type(edge) is list and 1 <= len(edge) <= 4,'invalid path length')
    for fid,direction in edge:
        integer(fid,0,2**32-1,'bad feed id')
        require(type(direction) is int and direction in (-1,1),'bad direction')
        feed = v['feeds'][str(fid)]
        src,dst = feed['base'],feed['quote']
        if direction == -1: src,dst = dst,src
        require(src == base and dst not in seen, 'malformed or cyclic route')
        base = dst; seen.add(dst)
        if fid not in obs: raise Unavailable('missing fresh quorum')
        (tick,t,p,e,c), receipts = obs[fid]
        unit = F(10)**e
        rr = [p*unit,(p-c)*unit,(p+c)*unit]
        if direction == -1: rr = [1/rr[0],1/rr[2],1/rr[1]]
        rates = [x*y for x,y in zip(rates,rr)]
        times.append(t); hashes.update(receipts)
        legs.append({'feed':fid,'base':src,'quote':dst,'direction':direction,
                     'publish_us':tick,'feed_update_us':t,'price':p,'exponent':e,'confidence':c,
                     'provider':'pyth-pro','proof_hashes':receipts})
    require(base == 'BTC','route did not terminate in BTC')
    if max(times)-min(times) > v['max_skew_us']: raise Unavailable('route feed skew')
    return rates, min(times), max(times), sorted(hashes), legs

def quote_btc(registry, *, height, round_us, proofs, asset):
    """Inputs must be consensus-committed. Returns no quote rather than inventing stale liquidity."""
    try:
        integer(round_us,1,U64,'invalid round')
        v = _snapshot(registry,height)
        require(isinstance(asset,str) and asset in v['assets'],'unregistered asset')
        options = v['assets'][asset]
        require(type(options) is list and 1 <= len(options) <= 8,'invalid path count')
        obs = _observations(v,round_us,proofs)
        valid = []
        for priority,route in enumerate(options):
            try: valid.append((priority,*_path(v,asset,route,obs)))
            except Unavailable: continue
        if not valid: raise Unavailable('no fresh eligible route')
        priority,(mid,lo,hi),old,new,hashes,legs = valid[0]
        for item in valid[1:]:
            alternate = item[1][0]
            if abs(alternate-mid)*10000 > min(alternate,mid)*v['max_divergence_bps']:
                raise Unavailable('eligible BTC paths diverge')
        return {'asset':asset,'quote':'BTC','numerator':mid.numerator,'denominator':mid.denominator,
                'sats':mid*SATS//1,'low_sats':lo*SATS//1,'high_sats':-(-hi*SATS//1),
                'round_us':round_us,'height':height,'registry_hash':digest(canon(v)),
                'proof_hashes':sorted({h for entry in valid for h in entry[4]}),'path':legs,'priority':priority,
                'checked_paths':[{'priority':entry[0],'proof_hashes':entry[4]} for entry in valid],'oldest_us':old,'newest_us':new}
    except (KeyError,TypeError,IndexError,ZeroDivisionError) as e:
        raise OracleError('invalid oracle configuration or inputs') from e
