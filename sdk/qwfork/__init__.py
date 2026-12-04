"""qwfork: ship a Bitcoin fork for a purpose, a la Qwencoin.

Every fork here is a hashfun launch: its own chain, mined into existence along a BTC curve and a QWEN curve,
anchored to a Bitcoin block and a Qwencoin block, swappable with both by the same HTLC. What differs between
forks is a descriptor (name, ticker, curve, spacing, fee, purpose); what does not differ is the consensus,
which is hashfun's, run by one node program for every fork. That is the base nobody gets to change, and this
SDK enforces it: it uses only the hashfun release Qwencoin pins by sha256 (qwfork.base), and refuses a
launch file that release's own parser refuses.

Nothing here needs a node or a synced chain: Bitcoin is read from two public explorers run by different
operators (their answers must match), Qwencoin from a public Qwencoin node, launches from the site that runs
them. A node is for mining and for checking it all yourself (qwfork.base.hashfun() gives the same code it runs).

    qwfork base                      the pinned consensus, fetched and checked
    qwfork anchors                   the Bitcoin and Qwencoin blocks a launch made now would be anchored to
    qwfork terms --qwen-total 300    what a launch costs to create and settle
    qwfork plan  ...                 a launch previewed locally, nothing sent
    qwfork launch ...                created on the site (a public node: no sync), then verified
    qwfork verify TICKER|FILE        every rule, both anchors against public chains, collisions with live launches
    qwfork links TICKER              stable aichat.fyi deeplinks for it
"""
__version__ = "0.1.0"
SITE = "https://aichat.fyi"
