"""Only for offline/regtest tests; these well-known synthetic keys are NEVER production anchors."""
import struct
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from . import MAGIC, INNER
def key(i=1):return Ed25519PrivateKey.from_private_bytes(bytes([i])*32)
def public(k):return k.public_key().public_bytes_raw().hex()
def envelope(k, payload):return MAGIC+k.sign(payload)+bytes.fromhex(public(k))+struct.pack('<H',len(payload))+payload
def signed(k, tick, rows, channel=1):
    payload=struct.pack('<IQBB',INNER,tick,channel,len(rows))
    for fid,p,c,e,t in rows:
        payload+=struct.pack('<IBBqBhBQB BQ',fid,4,0,p,4,e,5,c,12,1,t)
    return envelope(k,payload)
def registry(keys=None,quorum=1):
    return {'format':'btc-oracle/1','versions':[{'activation_height':0,'adapter':'pyth-pro-ed25519-v1',
            'signers':[public(k) for k in (keys or [key()])],'quorum':quorum,'channel':1,'max_age_us':5_000_000,
            'max_skew_us':1_000_000,'max_conf_bps':100,'max_divergence_bps':50,'required_providers':1,
            'feeds':{'1':{'base':'BTC','quote':'USD'},'98':{'base':'XAU/ozt','quote':'USD'},
                     '99':{'base':'XAU/g','quote':'BTC'}},
            'assets':{'XAU/g':[{'from':'XAU/ozt','scale':[10_000_000,311_034_768],'legs':[[98,1],[1,-1]]}]}}]}
def stock_fixture(tick):
    return signed(key(),tick,[(1,10000000,1000,-2,tick),(98,311034768,10000,-5,tick)])
