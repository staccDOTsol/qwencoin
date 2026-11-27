"""v8 market data translators. A firm on-chain hedge is not inferred from a quote or signature."""
from decimal import Decimal
import hashlib,re
from .gate import Reject,need,atoms,hx,whole

def native_atoms(x):
    v=atoms(x); need(whole(v),'nonpositive, too large or too precise'); return v

def quote_pool(record,direction,input_atoms,min_out=1):
    """Integer x*y=k with input fee in bps, floor output once. Does not change on-chain reserves."""
    need(direction in ('A_TO_B','B_TO_A') and whole(input_atoms) and whole(min_out),'request invalid')
    need(isinstance(record.get('id'),str) and bool(record['id']),'unknown pool')
    tokens=(record['chain_a'],record['chain_b']);need(tokens[0]!=tokens[1],'self pair')
    ra,rb=(native_atoms(record['reserve_a']),native_atoms(record['reserve_b']))
    fee=record['fee_bps'];need(whole(fee,1,500),'bad pool fee')
    if direction=='B_TO_A': tokens=tokens[::-1];ra,rb=rb,ra
    net=input_atoms*(10000-fee); out=rb*net//(10000*ra+net)
    need(out>=min_out and out<rb,'not executable at min-out')
    return {'venue':'v8-amm','id':record['id'],'give':tokens[0],'give_atoms':input_atoms,
            'receive':tokens[1],'receive_atoms':out,'status':'indicative','fee_bps':fee}

def canonical_otc(o):
    fields=[o['maker'],o['give_chain'],o['give_amount'],o['get_chain'],o['get_amount'],str(o['timelock_hrs']),o.get('contact',''),str(o['ts'])]
    need(all(isinstance(x,str) and len(x)<=256 and '\n' not in x and '\r' not in x for x in fields),'ambiguous OTC fields')
    return ('superchain-otc-v1\n'+'\n'.join(fields)).encode()

def quote_otc(order,at,verify,expected_give,expected_get,max_age=300):
    """verify(pub,sig,canonical_bytes) must be a trusted BIP340 verifier, e.g. v8 graph.covenant.verify.
    Re-verify at use time. An unbacked quote cannot mint collateral or mark a position.
    """
    need(whole(at) and whole(max_age,1,7*86400) and whole(order['ts']) and 0<=at-order['ts']<=max_age,'OTC quote outside window')
    need(whole(order['timelock_hrs'],1,168) and hx(order['maker'],32) and hx(order['sig'],64),'invalid signed terms')
    need((order['get_chain'],order['give_chain'])==(expected_give,expected_get) and expected_get!=expected_give,'wrong OTC pair')
    msg=canonical_otc(order);pub=bytes.fromhex(order['maker']);sig=bytes.fromhex(order['sig'])
    need(verify(pub,sig,msg) is True,'invalid OTC signature')
    oid=hashlib.sha256(msg+sig).hexdigest()[:16]
    need(order.get('id',oid)==oid,'wrong OTC ID')
    return {'venue':'v8-otc','id':oid,'give':expected_give,'give_atoms':native_atoms(order['get_amount']),
            'receive':expected_get,'receive_atoms':native_atoms(order['give_amount']),'maker':order['maker'],
            'status':'signed-indication','asof':order['ts'],'expires_locally':order['ts']+max_age}
