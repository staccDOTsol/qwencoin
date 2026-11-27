from .risk import Contract,RiskEngine


def example(kind="perpetual",balances=None,**kw):
    if balances is None: balances={"alice":5000,"bob":5000,"maker":20000}
    e=RiskEngine(Contract("GRAM-"+("PERP" if kind=="perpetual" else "FUT"),
                          "XAU:gram/BTC:sat",kind,300 if kind=="dated" else 0,
                          funding_interval=100,**kw))
    def send(op,ts,**data):
        return e.apply({"op":op,"ts":ts,"id":f"cmd-{len(e.events)+1}",**data})
    def price(ts,idx,impact=None):
        return send("index",ts,reference=e.contract.reference,proof_id=f"fixture-{ts}",
                    index=idx,impact=idx if impact is None else impact,published=ts)
    for w,n in balances.items(): send("credit",0,account=w,sats=n)
    return e,send,price


def examples():
    e,s,px=example()
    px(1,1000);s("reserve",1,account="alice",order="bid-a",side="buy",qty=2,price=1000)
    s("fill",2,buyer="alice",seller="bob",qty=2,price=1000,buy_order="bid-a")
    px(99,1200,1212)
    before=e.snapshot()
    fund=s("funding",100,boundary=100)
    s("fill",101,buyer="bob",seller="alice",qty=2,price=1200,buy_reduce_only=True,sell_reduce_only=True)
    e2,s2,px2=example(balances={"alice":150,"bob":5000,"maker":2000})
    s2("insurance_credit",0,sats=30); px2(1,1000)
    s2("fill",2,buyer="alice",seller="bob",qty=1,price=1000);px2(3,800)
    s2("place",3,account="maker",order="liq-bid",side="buy",qty=1,price=800)
    liq=s2("liquidate",3,account="alice")
    e3,s3,px3=example(kind="dated")
    px3(1,1000);s3("fill",2,buyer="alice",seller="bob",qty=2,price=1000)
    settle=s3("expire",320,reference=e3.contract.reference,round=300,proof_id="fixture-expiry",index=1100,published=300)
    return {"synthetic_only":True,"perpetual":{"index_mark_last_before_funding":[before[k] for k in ("index","mark","last")],
            "funding":fund,"alice_final_sats":e.equity("alice"),"bob_final_sats":e.equity("bob"),"state_hash":e.state_hash()},
            "liquidation":{"fill":liq,"maker_position":e2.pos("maker"),"estate":e2.equity("alice"),"state_hash":e2.state_hash()},
            "dated":{"expiry":settle,"alice_final_sats":e3.equity("alice"),"bob_final_sats":e3.equity("bob"),"state_hash":e3.state_hash()}}
