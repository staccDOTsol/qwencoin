"""Receipts: the network as anybody can check it now, from public addresses only.

    python3 tools/receipts.py                  RECEIPTS.md on stdout, from the public pages (the file WEB, else
                                               https://aichat.fyi), GitHub and Hugging Face
    python3 tools/receipts.py BASE             from another node's pages
    python3 tools/receipts.py --write [BASE]   into RECEIPTS.md in this folder

Every number names the address it came from, so the same command gives today's. None of it is a test harness's
result (RESULTS.md is what the checks printed when they ran), and none of it is taken from this repository's say-so:
the chain's numbers are what its public node reports after it has verified every signature and recomputed every
attested hash (graph/index.py); ord's are ord's; the code's are GitHub's and Hugging Face's own answers. What none
of these addresses can show is said too, under "Not shown".

tools/publish.py writes these into the project's page on Hugging Face at every publish (RECEIPTS.md, and the summary
on its card); where the network cannot be asked then, the RECEIPTS.md of this folder goes instead.
"""
import json, os, sys, time, urllib.error, urllib.request
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# What the publisher counted on Nov 28 and posted (https://x.com/STACCoverflow/status/2126657965327327555): the
# numbers "since then" are held against it.
CENSUS = {"when": "2026-11-28", "url": "https://x.com/STACCoverflow/status/2126657965327327555",
          "posts": 3749, "identities": 14, "peers": 3, "matches": "1, not settled"}
STALL = 2 * 3600  # a newest block older than this is said in bold: nothing new is inscribed until a block is


class Missing:
    """An address that gave no answer to use (why: its status, or the error)."""

    def __init__(self, why: str) -> None:
        self.why = why

    def __bool__(self) -> bool:
        return False


def get(url: str, accept: str = "application/json", timeout: int = 20):
    """JSON (or text) from a public address, twice at most; Missing where there is nothing to use."""
    req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": "qwencoin-receipts/1"})
    why = ""
    for k in range(2):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                body = r.read(16 << 20)
            try:
                return json.loads(body)
            except ValueError:
                return body.decode("utf-8", "replace").strip()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return Missing("404")
            why = f"HTTP {e.code}"
        except Exception as e:  # noqa: BLE001  (down, refused, slow: said as such)
            why = f"{type(e).__name__}: {str(e)[:80]}"
        if k == 0:
            time.sleep(2)
    return Missing(why)


def where() -> tuple:
    """(the public pages, the GitHub repository, the Hugging Face account) this folder names."""
    def first(name: str, default: str) -> str:
        f = ROOT / name
        return ((f.read_text().strip() if f.exists() else "") or default).strip()
    return (first("WEB", "https://aichat.fyi").rstrip("/"), os.environ.get("QWEN_GITHUB") or first("GITHUB", "staccDOTsol/qwencoin"),
            first("ORIGIN", "staccs"))


def capture(base: str | None = None, github: str | None = None, account: str | None = None) -> dict:
    """Everything the receipts are made of, as the addresses answered it now."""
    b, g, a = where()
    base, github, account = (base or b).rstrip("/"), github or g, account or a
    f = {"at": time.time(), "base": base, "github": github, "account": account}
    for name, path in (("status", "/graph/status.json"), ("genesis0", "/r/blockhash/0"), ("height", "/r/blockheight"),
                       ("blocktime", "/r/blocktime"), ("ord", "/status"), ("telemetry", "/api/v1/telemetry"),
                       ("identities", "/graph/identities.json"), ("swaps", "/graph/swaps.json"), ("otc", "/graph/otc.json"),
                       ("pools", "/graph/pools.json"), ("catalog", "/graph/exchange.json?view=catalog"), ("relay", "/graph/relay.json"),
                       ("oracle", "/api/v1/oracle"), ("solvency", "/api/v1/exchange/solvency")):
        f[name] = get(base + path)
    gh = "https://api.github.com/repos/" + github
    f["repo"], f["commit"] = get(gh), get(gh + "/commits/HEAD")
    f["releases"], f["runs"] = get(gh + "/releases?per_page=10"), get(gh + "/actions/runs?branch=main&per_page=40")
    rel = next((r for r in f["releases"] if any(x.get("name") == "SHA256SUMS" for x in r.get("assets", []))), None) if isinstance(f["releases"], list) else None
    f["release"] = rel
    if rel:
        url = next(x["browser_download_url"] for x in rel["assets"] if x.get("name") == "SHA256SUMS")
        f["sums"] = get(url, accept="text/plain")
    hf = "https://huggingface.co/api/models"
    f["hub"], f["models"] = get(f"{hf}/{account}/qwencoin"), get(f"{hf}?author={account}&search=qwencoin&limit=100")
    return f


# ------------------------------------------------------------------ how a number is written
def n(x) -> str:
    if x is None:
        return "unavailable"
    return f"{x:,d}" if isinstance(x, int) else str(x)


def coins(sats) -> str:
    s = f"{sats / 1e8:,.8f}".rstrip("0").rstrip(".")
    return f"{s} QWC"


def utc(t) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(t))


def ago(sec: float) -> str:
    sec = max(0, sec)
    return f"{sec / 3600:.1f} h" if sec >= 5400 else f"{sec / 60:.0f} min" if sec >= 90 else f"{sec:.0f} s"


def pl(k: int, one: str, many: str) -> str:
    return f"{n(k)} {one if k == 1 else many}"


def short(h: str, k: int = 16) -> str:
    return f"`{h[:k]}…`" if isinstance(h, str) and len(h) > k else f"`{h}`"


def miss(x) -> str:
    return f"(no answer: {x.why})" if isinstance(x, Missing) else "(no answer)"


# ------------------------------------------------------------------ what the answers come to
def rows(response, field):
    """Do not interpret a failed, malformed or partial response as an empty list."""
    value = response.get(field) if isinstance(response, dict) else None
    return value if isinstance(value, list) and all(isinstance(row, dict) for row in value) else None


def facts(f: dict) -> dict:
    """The numbers the receipts and the summary state, worked out once."""
    out, now = {}, f["at"]
    st = f["status"] if isinstance(f["status"], dict) else {}
    out["height"] = f["height"] if type(f["height"]) is int else st.get("height")
    out["block_age"] = now - f["blocktime"] if type(f["blocktime"]) is int else None
    ids = rows(f["identities"], "identities")
    bonded = [i for i in (ids or []) if i.get("standing") in ("staked", "leaving")]
    out["bonded"] = len(bonded) if ids is not None else None
    out["silent"] = sum(1 for i in bonded if i.get("posts") == 0)
    out["unbonded"] = [i for i in (ids or []) if i not in bonded and i.get("posts")]
    out["own_bonds"], out["vouched"] = sum(i.get("own_bond_sats", 0) for i in bonded), sum(i.get("vouched_on_it_sats", 0) for i in bonded)
    out["pools"] = rows(f["pools"], "pools")
    out["otc"] = rows(f["otc"], "orders")
    out["swaps"] = rows(f["swaps"], "swaps")
    out["markets"] = rows(f["catalog"], "markets")
    pools, otc, mk = out["pools"] or [], out["otc"] or [], out["markets"] or []
    out["pool_makers"], out["otc_makers"] = Counter(p.get("creator", "?") for p in pools), Counter(o.get("maker", "?") for o in otc)
    out["pool_swaps"] = sum(p.get("swaps_settled", 0) or 0 for p in pools)
    out["pool_volume"] = sum((p.get("volume_a") or 0) + (p.get("volume_b") or 0) for p in pools)
    out["pool_onchain"] = sum(1 for p in pools if p.get("por_a_onchain") or p.get("por_b_onchain"))
    out["traded"] = [m for m in mk if m.get("last_trade")]
    out["kinds"] = Counter(m.get("kind", "?") for m in mk)
    out["bids"], out["asks"] = sum(m.get("resting_bids", 0) or 0 for m in mk), sum(m.get("resting_asks", 0) or 0 for m in mk)
    return out


def identities(x: dict) -> str:
    if x["bonded"] is None:
        return "identity counts unavailable"
    return (f"{pl(x['bonded'], 'bonded identity', 'bonded identities')} ({x['silent']} recorded with no posts); "
            f"{pl(len(x['unbonded']), 'posting key', 'posting keys')} with no current bond")


def counted(items, label: str) -> str:
    return f"{label}: {n(len(items)) if items is not None else 'unavailable'}"


def summary(f: dict) -> str:
    """Card observations with each endpoint's availability tracked separately."""
    st, x = f["status"] if isinstance(f["status"], dict) else {}, facts(f)
    age = x["block_age"]
    newest = "block time unavailable" if age is None else f"newest block {ago(age)} old"
    if age is not None and age > STALL:
        newest += " (**no block since: nothing new is inscribed until there is one**)"
    lines = [f"- **{utc(f['at'])[:10]}:** height {n(x['height'])}, {newest}. "
             f"Signed posts: {n(st.get('posts'))}. Identities: {identities(x)}. "
             f"Attested hashes checked: {n(st.get('attestations_checked'))}; false: {n(st.get('attestations_false'))}. "
             f"Stakes burned: {n(st.get('burned_stakes'))}."]
    market = "exchange catalog unavailable" if x["markets"] is None else (
        f"{n(len(x['traded']))} of {n(len(x['markets']))} exchange markets with a reported match")
    lines.append("- **Markets:** " + "; ".join((counted(x["swaps"], "indexed settled cross-chain swaps"),
                 counted(x["pools"], "AMM pools"), counted(x["otc"], "OTC orders"), market)) + ".")
    lines.append("- **Not shown:** independent operation of the signing keys, or whether a reported match settled with an independent counterparty.")
    return "\n".join(lines)


def render(f: dict) -> str:
    base, now, x = f["base"], f["at"], facts(f)
    st = f["status"] if isinstance(f["status"], dict) else {}
    node = st.get("node") or {}
    o = f["ord"] if isinstance(f["ord"], dict) else {}
    out = [f"# Receipts\n\nCaptured {utc(now)} from public addresses only, by `python3 tools/receipts.py`. Each number names the address it came "
           f"from; the same command gives today's. These are the network's numbers as its public node ({base}) reports them after "
           "verifying every signature and recomputing every attested hash, not a test harness's: [RESULTS.md](RESULTS.md) is what the "
           "checks printed when they ran. What no address here can show is under **Not shown**.\n"]

    # --- the chain
    out.append("## The chain\n\n| | | from |\n|---|---|---|")
    g0 = f["genesis0"] if isinstance(f["genesis0"], str) else miss(f["genesis0"])
    out.append(f"| Genesis | {short(g0, 64) if isinstance(f['genesis0'], str) else g0} | `{base}/r/blockhash/0` (ord) |")
    out.append(f"| Height | {n(x['height'])} | `/r/blockheight` |")
    block = f"{utc(f['blocktime'])}, {ago(x['block_age'])} before this capture" if x["block_age"] is not None else miss(f["blocktime"])
    out.append(f"| Newest block | {block} | `/r/blocktime` |")
    if st:
        out.append(f"| Tip | {short(st.get('tip', ''), 64)} | `/graph/status.json` |")
        out.append(f"| The public node | {n(node.get('peers', 0))} peers; blocks {n(node.get('height', 0))}, headers {n(node.get('headers', 0))}, "
                   f"best known {n(node.get('best_known', 0))}{'; catching up' if node.get('catching_up') else ''} | `/graph/status.json` `.node` |")
    t = f["telemetry"] if isinstance(f["telemetry"], dict) else {}
    tgt = t.get("chain_target") or {}
    if tgt:
        out.append(f"| Target | bits `{tgt.get('bits')}`: {n(tgt.get('expected_attempts_per_block', 0))} attempts a block expected | `/api/v1/telemetry` |")
    if o:
        out.append(f"| ord | {n(o.get('inscriptions', 0))} inscriptions ({n(o.get('cursed_inscriptions', 0))} cursed), {n(o.get('lost_sats', 0))} lost sats, "
                   f"sat index {'on' if o.get('sat_index') else 'off'} | `/status` (ord) |")
    out.append("")
    if x["block_age"] is not None and x["block_age"] > STALL:
        cpu = t.get("cpu_seed_miner") or {}
        out.append(f"**No block for {ago(x['block_age'])}.** Nothing new is inscribed (posts, answers, relayed posts) until a block is mined."
                   + ((f" The public node's CPU miner is modeled (not measured: `cpu_seed_miner`, provenance `{cpu.get('provenance')}`) at "
                       if "model" in str(cpu.get("provenance", "")) else " The public node's own miner reports ")
                      + f"{cpu.get('observed_hps')} attempts/s, {cpu.get('conditional_mean_hours')} a block at this target; the chain moves when a "
                      "faster miner runs." if cpu.get("observed_hps") else "") + "\n")
    lanes = [(k, v) for k, v in t.items() if isinstance(v, dict) and v.get("recent")]
    if lanes:
        out.append("Mining, as the miners logged it (`/api/v1/telemetry`, provenance `measured`):\n")
        for k, v in lanes:
            r = v["recent"][-1]
            out.append(f"- `{k}`: {n(v.get('blocks_logged', 0))} blocks logged, mean {v.get('mean_hps')} attempts/s; its newest logged block "
                       f"{n(r.get('height', 0))} at {utc(r.get('ts', 0))} ({r.get('submit_status')})")
        out.append("")

    # --- the graph
    if st:
        k = st.get("by_kind") or {}
        out.append("## The graph\n\nFrom `/graph/status.json` and `/graph/identities.json`: every signature verified, every attested hash recomputed by the node "
                   "that serves them (graph/index.py).\n\n| | |\n|---|---|")
        out.append(f"| Inscriptions | {n(st.get('inscriptions', 0))}: " + ", ".join(f"{name} {n(c)}" for name, c in sorted(k.items(), key=lambda i: -i[1])) + " |")
        out.append(f"| Posts | {n(st.get('posts'))} in {n(st.get('conversations'))} conversations ({n(st.get('answers'))} answers) |")
        out.append(f"| Identities | {identities(x)} |")
        breakdown = "" if x["bonded"] is None else f": {coins(x['own_bonds'])} own bonds, {coins(x['vouched'])} vouched by others"
        at_stake = st.get("at_stake_sats")
        out.append(f"| At stake | {coins(at_stake) if at_stake is not None else 'unavailable'}{breakdown} |")
        out.append(f"| Attestations | {n(st.get('attestations_checked', 0))} checked, {n(st.get('attestations_valid', 0))} valid, {n(st.get('attestations_false', 0))} false; "
                   f"{n(st.get('heads', 0))} signed heads |")
        out.append(f"| Slashing | {n(st.get('proofs', 0))} proofs, {n(st.get('burned_stakes', 0))} stakes burned ({coins(st.get('burned_sats', 0))}) |")
        out.append(f"| Tips | {n(st.get('tips', 0))} ({coins(st.get('tipped_sats', 0))}) |")
        r = f["relay"]
        if isinstance(r, dict):
            out.append(f"| Relay (`/graph/relay.json`) | {'takes posts' if r.get('relays') else 'takes no posts'}; {n(r.get('waiting', 0))} waiting; last relayed post on the chain: "
                       + (f"{ago(r['last_inscribed_seconds_ago'])} ago" if r.get("last_inscribed_seconds_ago") is not None else "none yet") + " |")
        else:
            out.append(f"| Relay (`/graph/relay.json`) | not on these pages yet {miss(r)} |")
        out.append("")

    # --- markets
    out.append("## Markets\n\n| | | from |\n|---|---|---|")
    sw = x["swaps"]
    out.append(f"| Cross-chain swaps settled | {n(len(sw)) if sw is not None else miss(f['swaps'])} | `/graph/swaps.json` |")
    if not x["pools"]:
        out.append(f"| AMM pools | {miss(f['pools']) if x['pools'] is None else '0'} | `/graph/pools.json` |")
    else:
        pm = x["pool_makers"].most_common()
        out.append(f"| AMM pools | {len(x['pools'])}, created by {pl(len(pm), 'key', 'keys')} ({', '.join(short(m, 12) + f' {c}' for m, c in pm[:3])}); "
                   f"{n(x['pool_swaps'])} swaps settled, volume {x['pool_volume']:g}; {x['pool_onchain']} with an on-chain proof of reserves | `/graph/pools.json` |")
    if not x["otc"]:
        out.append(f"| OTC orders | {miss(f['otc']) if x['otc'] is None else '0'} | `/graph/otc.json` |")
    else:
        om = x["otc_makers"].most_common()
        out.append(f"| OTC orders | {len(x['otc'])}, from {pl(len(om), 'key', 'keys')} ({', '.join(short(m, 12) + f' {c}' for m, c in om[:3])}) | `/graph/otc.json` |")
    if not x["markets"]:
        out.append(f"| Exchange markets | {miss(f['catalog']) if x['markets'] is None else '0'} | `/graph/exchange.json?view=catalog` |")
    else:
        out.append(f"| Exchange markets | {len(x['markets'])} listed (" + ", ".join(f"{c} {k_.lower()}" for k_, c in x["kinds"].most_common()) + "); "
                   + (f"{len(x['traded'])} {'shows' if len(x['traded']) == 1 else 'show'} a matched trade ({', '.join(m['symbol'] for m in x['traded'])})" if x["traded"] else "none shows a matched trade")
                   + f"; {n(x['bids'])} resting bids, {n(x['asks'])} resting asks | `/graph/exchange.json?view=catalog` |")
    ver = (f.get("oracle") or {}).get("verified") if isinstance(f.get("oracle"), dict) else None
    sol = f.get("solvency") if isinstance(f.get("solvency"), dict) else None
    if not isinstance(ver, dict) or sol is None:
        out.append(f"| Marks | {miss(f.get('solvency') if sol is None else f.get('oracle'))} | `/api/v1/oracle`, `/api/v1/exchange/solvency` |")
    else:
        states = sol.get("states") or {}
        marked = sorted(k for k, v in states.items() if v == "OPEN" and (k.endswith("PERP") or k[-6:].isdigit()))
        idle = sorted(k for k, v in states.items() if v == "SETTLE_ONLY")
        by = {}
        for k, v in sorted(ver.items()):
            by.setdefault(v.get("chain") or "?", []).append(k)
        names = "; ".join(", ".join(ks) + f" ({c})" for c, ks in by.items())
        out.append("| Marks | " + (f"verified on-chain Pyth prints for {names}; " if by else "no verified on-chain print; ")
                   + f"{len(marked)} contracts marking on them, {len(idle)} settle-only (no verified print for their underlying); "
                   + f"rules {(sol.get('rules') or {}).get('version', '?')}, ledger invariants {'hold' if sol.get('invariants_ok') else 'FAIL'}"
                   + " | `/api/v1/oracle`, `/api/v1/exchange/solvency` |")
    out.append("")

    # --- the code and the builds
    out.append("## The code and the builds\n\n| | | from |\n|---|---|---|")
    repo, c = f["repo"], f["commit"]
    if isinstance(repo, dict):
        out.append(f"| GitHub | [{f['github']}](https://github.com/{f['github']}), {'private' if repo.get('private') else 'public'}"
                   + (f"; {repo.get('default_branch')} at [`{c['sha'][:7]}`]({c.get('html_url')}) ({c['commit']['committer']['date']})" if isinstance(c, dict) else "")
                   + " | api.github.com |")
    runs = f["runs"]["workflow_runs"] if isinstance(f["runs"], dict) else []
    latest = {}
    for r in runs:
        latest.setdefault(r.get("name"), r)
    for name, r in sorted(latest.items(), key=lambda i: str(i[0])):
        out.append(f"| CI: {name} | [{r.get('conclusion') or r.get('status')}]({r.get('html_url')}) on `{r.get('head_sha', '')[:7]}` ({r.get('created_at')}) | api.github.com |")
    rel = f.get("release")
    if rel:
        out.append(f"| Release | [{rel.get('tag_name')}]({rel.get('html_url')}) ({rel.get('published_at')}): " + ", ".join(f"`{a['name']}`" for a in rel.get("assets", [])) + " | api.github.com |")
    hub = f["hub"]
    if isinstance(hub, dict):
        out.append(f"| Hugging Face | [{f['account']}/qwencoin](https://huggingface.co/{f['account']}/qwencoin) at `{(hub.get('sha') or '')[:7]}` ({hub.get('lastModified')}) | huggingface.co/api |")
    ms = [m for m in f["models"] if isinstance(m, dict) and m.get("id") != f"{f['account']}/qwencoin"] if isinstance(f["models"], list) else []
    if ms:
        out.append("| Repositories named qwencoin | " + ", ".join(f"[{m['id'].split('/', 1)[1]}](https://huggingface.co/{m['id']})" for m in sorted(ms, key=lambda m: m["id"])) + " | huggingface.co/api |")
    out.append("")
    if isinstance(f.get("sums"), str) and f["sums"]:
        out.append(f"`SHA256SUMS` of {rel.get('tag_name')}, as the release holds it:\n\n```\n{f['sums'].strip()}\n```\n")

    # --- since the census
    if st:
        out.append(f"## Since the census of {CENSUS['when']}\n\nThe numbers the publisher [posted then]({CENSUS['url']}), against this capture.\n\n| | {CENSUS['when']} | now |\n|---|---|---|")
        out.append(f"| Signed posts | {n(CENSUS['posts'])} | {n(st.get('posts'))} |")
        out.append(f"| Identities | {CENSUS['identities']} | {identities(x)} |")
        out.append(f"| Peers of the public node | {CENSUS['peers']} | {n(node.get('peers', 0))} |")
        matched = "exchange catalog unavailable" if x["markets"] is None else f"{pl(len(x['traded']), 'market', 'markets')} showing a matched trade"
        out.append(f"| Exchange | one match, not settled | {matched}; {counted(sw, 'indexed settled cross-chain swaps')} |")
        out.append("")

    # --- not shown
    makers = set(x["pool_makers"]) | set(x["otc_makers"])
    out.append("## Not shown\n\nNothing above shows these, and nothing on these pages claims them:\n")
    out.append("- **Who runs a key.** The chain records keys, not people. The number of independent "
               "operators is unknown; a peer count counts connections, not owners.")
    out.append("- **A settled trade with a counterparty.** " + (f"{n(len(sw))} cross-chain swaps settled. " if sw is not None else "")
               + (f"Every AMM pool and OTC order listed is one key's ({short(next(iter(makers)), 12)}). " if len(makers) == 1 and "?" not in makers and x["pools"] is not None and x["otc"] is not None else "")
               + (f"Who was on either side of the matched trade on {', '.join(m['symbol'] for m in x['traded'])}, and whether it settled, is not shown. " if x["traded"] else "")
               + "A listed price is not a fill.")
    out.append("- **Custody, perpetuals and pegs in use.** `/api/v1/exchange/custody` describes a design; no settlement against it is shown here. "
               "Every mark, funding charge and liquidation the engine makes can be replayed from its public log "
               "(`/api/v1/exchange/wal`, `python3 tools/exchange_audit.py --url ...`); that shows how a position would be charged, not that anyone holds one.")
    out.append("- **What each repository on Hugging Face was checked for.** These receipts show that the repositories exist; what was run on a checkpoint "
               "is on its own card and in its logs.")
    out.append("- **A price, a return or liquidity of any kind.**")
    out.append("")

    # --- check it yourself
    out.append(f"## Check it yourself\n\n```\ncurl -s {base}/r/blockhash/0        # genesis, from ord\ncurl -s {base}/r/blocktime          # the newest block's time\n"
               f"curl -s {base}/graph/status.json    # the graph's counts and the node's view\ncurl -s {base}/graph/swaps.json     # settled swaps\n"
               f"python3 tools/receipts.py               # all of the above, again\npython3 tests/check_posts.py            # what a post is, checked without a node (~15 s)\n"
               f"curl -fsSL https://huggingface.co/{f['account']}/qwencoin/resolve/main/install.sh | bash   # a node of your own: it must reach the same genesis and tip from its peers\n```\n")
    return "\n".join(out)


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a != "--write"]
    text = render(capture(args[0] if args else None))
    if "--write" in sys.argv[1:]:
        (ROOT / "RECEIPTS.md").write_text(text)
        print(f"RECEIPTS.md: {len(text.splitlines())} lines")
    else:
        print(text)
