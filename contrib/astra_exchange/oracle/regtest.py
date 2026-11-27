"""Anchor full, identical oracle proof bytes on two isolated Bitcoin Core regtest histories.
Uses explicit-block construction (OP_RETURN exceeds normal 28.1 relay defaults). No mainnet RPC."""
import argparse,json,struct,tempfile
from pathlib import Path
from settlement.regtest import Local
from . import verify_proof
from .state import OracleChain
from .fixture_tools import registry,stock_fixture
PUBLIC_VECTOR_KEY='74313a6525edf99936aa1477e94c72bc5cc617b21745f5f03296f3154461f214'

def unpack(raw):
    if not raw.startswith(b'QWOR\x01'):raise ValueError('bad magic')
    proofs=[]; i=5
    while i<len(raw):
        if i+2>len(raw):raise ValueError('truncated')
        size=int.from_bytes(raw[i:i+2],'big');i+=2
        if not size or i+size>len(raw):raise ValueError('invalid proof framing')
        proofs.append(raw[i:i+size]);i+=size
    return proofs

def run(binaries):
    upstream=bytes.fromhex((Path(__file__).parent/'fixtures'/'pyth-upstream-test.hex').read_text())
    reg=registry();reg['versions'][0]['signers'].append(PUBLIC_VECTOR_KEY)
    with tempfile.TemporaryDirectory(prefix='btc-oracle-regtest-') as tmp, Local(Path(tmp)/'a',binaries) as a, Local(Path(tmp)/'b',binaries) as b:
        times=[node.call('getblockchaininfo')['mediantime'] for node in (a,b)]
        t=min(times)*10**6
        payload=b'QWOR\x01'+b''.join(struct.pack('>H',len(z))+z for z in [upstream,stock_fixture(t)])
        rows=[]
        for n,node in enumerate((a,b)):
            parent=node.call('getbestblockhash')
            raw=node.call('createrawtransaction',[],[{'data':payload.hex()}])
            funded=node.call('fundrawtransaction',raw)['hex']
            signed=node.call('signrawtransactionwithwallet',funded);assert signed['complete']
            h=node.call('generateblock',node.address,[signed['hex']])['hash']
            block=node.call('getblock',h,2);spk=[o['scriptPubKey'] for tx in block['tx'] for o in tx['vout'] if o['scriptPubKey']['type']=='nulldata' and o['scriptPubKey']['asm'].startswith('OP_RETURN 51574f52')]
            assert len(spk)==1
            proofs=unpack(bytes.fromhex(spk[0]['asm'].split()[1]));assert verify_proof(proofs[0],[PUBLIC_VECTOR_KEY])['feeds'][2][0]==100000000
            # Both use the same bytes. One requires a subsecond age; construct divergent policy
            # deterministically via stricter max confidence rather than depending on wall-clock skew.
            local_reg=json.loads(json.dumps(reg))
            if n:local_reg['versions'][0]['max_conf_bps']=0
            policy=OracleChain('regtest-oracle-'+str(n),local_reg,genesis=parent)
            kw=dict(height=block['height'],prior_mtp_s=times[n],proofs=proofs,assets=['XAU/g'])
            receipt=policy.connect(h,parent,**kw)
            node.call('invalidateblock',h);assert node.call('getbestblockhash')==parent
            policy.disconnect(h);assert not policy.stack
            node.call('reconsiderblock',h);assert node.call('getbestblockhash')==h
            assert policy.connect(h,parent,**kw)==receipt
            rows.append({'block':h,'height':block['height'],'chain':policy.chain_id,'proof_hashes':receipt['proof_hashes'],
                         'result':receipt['quotes']['XAU/g'],'reorg_replay':True})
        assert rows[0]['result']['sats']==100000 and rows[1]['result']['status']=='paused' and rows[0]['proof_hashes']==rows[1]['proof_hashes']
        return {'node':a.call('getnetworkinfo')['subversion'],'network':'two independent regtest histories, application verifier; not an activated native consensus rule','rows':rows}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--bitcoin-bin',required=True)
    print(json.dumps(run(p.parse_args().bitcoin_bin),sort_keys=True,indent=2))
