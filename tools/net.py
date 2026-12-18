"""Run a local qwencoin network: N nodes, each a qwencoind (SHA-256 in the weights) with its own ord.

    python3 tools/net.py up 3      start nodes n1..n3 (n1 listens, the others connect to it)
    python3 tools/net.py down
    python3 tools/net.py cli 2 getblockcount

Over the internet the same commands apply with -addnode=<host>:8733 instead of localhost.
"""
import fcntl, json, math, os, re, signal, subprocess, sys, time
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUN = Path(os.environ.get("QWEN_RUN") or ROOT / "run")  # the chain, the wallets, the logs
BIN = Path(os.environ.get("QWEN_BIN") or ROOT / "bin")  # the node programs (launchers that run libexec/ on lib/)
# the chain's work table: the MLP weights of Qwen3.5-0.8B, which every proof of work is a pass through
QWORK = Path(os.environ.get("QWEN_QWORK") or ROOT / "dist" / "qwork.bin")


BASE = int(os.environ.get("QWEN_PORT", "8733"))  # node 1 listens on the chain's own port
ORD_BASE = int(os.environ.get("QWEN_ORD_PORT", "18080"))


def port(i): return BASE + 10 * (i - 1)
def rpcport(i): return BASE - 1 + 10 * (i - 1)
def ordport(i): return ORD_BASE + i
def datadir(i): return RUN / f"n{i}"


def _tor_seed_mod():
    try:
        import importlib
        if str(ROOT / "tools") not in sys.path:
            sys.path.insert(0, str(ROOT / "tools"))
        return importlib.import_module("tor_seed")
    except Exception:
        return None


def onion_seeds() -> list:
    """Tor v3 `.onion` seeds to dial: QWEN_ONION_SEEDS, ONION_SEEDS, and run/ONION_SEED."""
    ts = _tor_seed_mod()
    if ts is not None:
        return ts.load_onion_seeds(root=ROOT, run_dir=RUN)
    text = os.environ.get("QWEN_ONION_SEEDS")
    if text is not None:
        if text.strip().lower() == "none":
            return []
        return [s for s in text.replace(",", " ").split() if s.lower().endswith(".onion") or ".onion:" in s.lower()]
    out = []
    for p in (ROOT / "ONION_SEEDS", RUN / "ONION_SEED"):
        if p.is_file():
            for raw in p.read_text(errors="replace").splitlines():
                ln = raw.split("#", 1)[0].strip()
                for tok in ln.replace(",", " ").split():
                    if (tok.lower().endswith(".onion") or ".onion:" in tok.lower()) and tok not in out:
                        out.append(tok)
    return out


def seed_transport_plan() -> dict:
    """Resolve active seed dial plan and explicit transport metadata (`tor` vs `clearnet`).

    Defaults to onion seeds when `QWEN_TRANSPORT` is `tor` (default) and onion seeds exist;
    explicitly records `effective_transport='clearnet'` when falling back to clearnet `SEEDS`
    such as `157.157.221.29:56877`. Never promotes omitted/unknown transport to `tor`.
    """
    ts = _tor_seed_mod()
    if ts is not None:
        try:
            return ts.resolve_dial_plan(root=ROOT, run_dir=RUN)
        except Exception:  # noqa: BLE001  (its channel certificates need leanify/, which a copy may not have, a rented pod
            pass           # that only follows tools/ graph/ rails/ hashformer/ tests/ among them: the plan below, without them)
    req_t = os.environ.get("QWEN_TRANSPORT", "tor").strip().lower() or "unspecified"
    osds = onion_seeds()
    csds = seeds()
    if req_t == "tor" and osds:
        return {
            "ok": True,
            "requested_transport": "tor",
            "effective_transport": "tor",
            "selected_seeds": osds,
            "onion_seeds": osds,
            "clearnet_seeds": csds,
            "clearnet_fallback": False,
            "onlynet_onion": True,
            "args": [],
            "conf_lines": [],
        }
    if req_t in ("tor", "clearnet") and csds:
        return {
            "ok": True,
            "requested_transport": req_t,
            "effective_transport": "clearnet",
            "selected_seeds": csds,
            "onion_seeds": osds,
            "clearnet_seeds": csds,
            "clearnet_fallback": (req_t == "tor"),
            "onlynet_onion": False,
            "args": [],
            "conf_lines": [],
        }
    return {
        "ok": req_t in ("tor", "clearnet"),
        "requested_transport": req_t,
        "effective_transport": req_t,
        "selected_seeds": [],
        "onion_seeds": osds,
        "clearnet_seeds": csds,
        "clearnet_fallback": False,
        "onlynet_onion": False,
        "args": [],
        "conf_lines": [],
    }


def _container_mem_mb() -> int | None:
    """Return Linux container/host memory ceiling in MiB (cgroup v2, cgroup v1, /proc/meminfo), or None."""
    limits_mb: list[int] = []
    # cgroup v2
    try:
        raw = Path("/sys/fs/cgroup/memory.max").read_text(encoding="utf-8").strip()
        if raw.isdigit():
            val = int(raw)
            if 0 < val < (1 << 50):
                limits_mb.append(val // (1024 * 1024))
    except OSError:
        pass
    # cgroup v1
    try:
        raw = Path("/sys/fs/cgroup/memory/memory.limit_in_bytes").read_text(encoding="utf-8").strip()
        if raw.isdigit():
            val = int(raw)
            if 0 < val < (1 << 50):
                limits_mb.append(val // (1024 * 1024))
    except OSError:
        pass
    # Linux /proc/meminfo fallback
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("MemTotal:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    kb = int(parts[1])
                    if kb > 0:
                        limits_mb.append(kb // 1024)
                break
    except OSError:
        pass
    return min(limits_mb) if limits_mb else None


def conf(i, n):
    # QWEN_BIND=0.0.0.0 opens n1's p2p port to other machines; QWEN_SEEDS=host:port,.. are clearnet peers;
    # QWEN_ONION_SEEDS / ONION_SEEDS are Tor v3 onion peers (preferred when QWEN_TRANSPORT=tor).
    bind = os.environ.get("QWEN_BIND", "127.0.0.1") if i == 1 else "127.0.0.1"
    low_mem = bool(os.environ.get("RUNPOD_POD_ID")) or ((_container_mem_mb() or 999999) <= 12288)
    env_dbcache = os.environ.get("QWEN_DBCACHE", "").strip()
    if env_dbcache:
        dbcache = int(env_dbcache)
    else:
        dbcache = 64 if low_mem else 256
    env_maxmempool = os.environ.get("QWEN_MAXMEMPOOL", "").strip()
    if env_maxmempool:
        maxmempool = int(env_maxmempool)
    else:
        maxmempool = 48 if low_mem else 128
    env_maxconn = os.environ.get("QWEN_MAXCONNECTIONS", "").strip()
    if env_maxconn:
        maxconnections = int(env_maxconn)
    else:
        maxconnections = 32 if low_mem else 64
    rpcthreads = int(os.environ.get("QWEN_RPCTHREADS", "16"))
    rpcworkqueue = int(os.environ.get("QWEN_RPCWORKQUEUE", "128"))

    req_transport = os.environ.get("QWEN_TRANSPORT", "tor").strip().lower()
    osds = onion_seeds()
    csds = seeds()
    qwen_seeds_none = os.environ.get("QWEN_SEEDS", "").strip().lower() == "none"

    # Activate Tor-by-default flags when QWEN_TOR=1, or when a local Tor SOCKS5 proxy is
    # actually reachable (preventing behind-NAT desktops without Tor installed from getting
    # trapped on `onlynet=onion` with 0 peers when `ONION_SEEDS` is populated).
    tor_flag = os.environ.get("QWEN_TOR", "").strip().lower()
    ts = _tor_seed_mod()
    tor_socks_ready = bool(ts is not None and not qwen_seeds_none and ts.tor_socks_probe())
    tor_active = False
    if tor_flag in ("1", "true", "yes", "on"):
        tor_active = True
    elif tor_flag not in ("0", "false", "no", "off"):
        if not qwen_seeds_none and req_transport == "tor" and tor_socks_ready:
            tor_active = True

    # Select remote seeds: Tor onion seeds when Tor is active and onion seeds exist;
    # fall back cleanly to clearnet SEEDS when local Tor SOCKS5 is unavailable.
    if req_transport == "tor" and osds and tor_active:
        remote_seeds = list(osds)
        if os.environ.get("QWEN_ALLOW_CLEARNET_FALLBACK") == "1":
            remote_seeds += [s for s in csds if s not in remote_seeds]
    elif req_transport == "clearnet":
        remote_seeds = list(csds)
    else:
        remote_seeds = list(csds)

    natpmp_flag = os.environ.get("QWEN_NATPMP", "").strip().lower()
    natpmp_val = "0" if (natpmp_flag in ("0", "false", "no", "off") or qwen_seeds_none or tor_active) else "1"

    lines = ["server=1", "txindex=1", "fallbackfee=0.0001", "keypool=5", f"dbcache={dbcache}",
             f"maxmempool={maxmempool}", f"maxconnections={maxconnections}", "listen=1",
             f"port={port(i)}", f"rpcport={rpcport(i)}", f"bind={bind}", "rpcbind=127.0.0.1",
             "rpcallowip=127.0.0.1", f"rpcthreads={rpcthreads}", f"rpcworkqueue={rpcworkqueue}",
             f"natpmp={natpmp_val}", "par=1",
             "maxtxfee=1", "datacarriersize=100000", "minrelaytxfee=0.00001", f"qwork={QWORK}"]

    if tor_active and ts is not None:
        onlynet_forced = os.environ.get("QWEN_ONLYNET_ONION", "").strip() == "1"
        has_local_peers = (n > 1 and not onlynet_forced)
        clearnet_selected = [s for s in remote_seeds if ts.classify_peer_transport(s) == "clearnet"]
        tor_lines = ts.qwencoind_tor_conf_lines(
            transport="clearnet" if (req_transport == "clearnet" or (clearnet_selected and not osds)) else "tor",
            onion_seeds=osds,
            clearnet_seeds=clearnet_selected,
            socks_host=os.environ.get("QWEN_TOR_SOCKS_HOST", ts.DEFAULT_TOR_SOCKS_HOST),
            socks_port=int(os.environ.get("QWEN_TOR_SOCKS_PORT", str(ts.DEFAULT_TOR_SOCKS_PORT))),
            ctrl_host=os.environ.get("QWEN_TOR_CTRL_HOST", ts.DEFAULT_TOR_CTRL_HOST),
            ctrl_port=int(os.environ.get("QWEN_TOR_CTRL_PORT", str(ts.DEFAULT_TOR_CTRL_PORT))),
            listen_onion=(i == 1),
            allow_clearnet=(has_local_peers or bool(clearnet_selected) or req_transport == "clearnet"),
        )
        lines.extend(tor_lines)
    else:
        lines.extend(["dnsseed=0", "listenonion=0"])

    # one link per pair of this machine's nodes: a node dials the ones before it (each dialing every other gave a
    # pair two connections, and a node among four others showed 7 peers)
    lines += [f"addnode=127.0.0.1:{port(j)}" for j in range(1, i)]
    for s in remote_seeds:
        lines.append(f"seednode={s}")
        lines.append(f"addnode={s}")
    if i == 1 and os.environ.get("QWEN_EXTERNAL"):  # host:port under which others reach node 1 (a mapped port, say)
        lines.append(f"externalip={os.environ['QWEN_EXTERNAL']}")
    return "\n".join(lines) + "\n"


def seeds() -> list:
    """Nodes elsewhere to dial: QWEN_SEEDS=host:port,.. or the file SEEDS in this folder (one per line or comma
    separated). QWEN_SEEDS=none: nobody, whatever the file says: a private network (the tests') stays private."""
    text = os.environ.get("QWEN_SEEDS") or ((ROOT / "SEEDS").read_text() if (ROOT / "SEEDS").exists() else "")
    if text.strip().lower() == "none":
        return []
    out = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        for s in line.replace(",", " ").split():
            if s and s not in out:
                out.append(s)
    return out


def cli(i, *args, wallet=None, check=True, timeout=900):
    cmd = [str(BIN / "qwencoin-cli"), f"-datadir={datadir(i)}", f"-rpcclienttimeout={timeout}"]
    if wallet:
        cmd.append(f"-rpcwallet={wallet}")
    try:
        r = subprocess.run(cmd + [str(a) for a in args], capture_output=True, text=True, timeout=timeout + 30)
    except subprocess.TimeoutExpired:
        if check:
            raise RuntimeError(f"n{i} {args}: no answer in {timeout}s")
        return ""
    except OSError as e:
        if check:
            raise RuntimeError(f"n{i} {args}: {e}") from e
        return ""
    if r.returncode and check:
        raise RuntimeError(f"n{i} {args}: {r.stderr.strip()}")
    out = r.stdout.strip()
    try:
        return json.loads(out)
    except ValueError:
        return out


def dynamic_fee_rate(i: int, floor: int = 2) -> int:
    """Resolve dynamic integer sat/vB fee rate for node `i`.

    Honors `QWG_FEE_RATE` env override when valid (>0); otherwise returns
    `max(floor, ceil(mempoolminfee), ceil(estimatesmartfee 2))` in sat/vB.
    """
    env_raw = os.environ.get("QWG_FEE_RATE", "").strip()
    if env_raw:
        try:
            v = int(math.ceil(float(env_raw)))
            if v >= 1:
                return v
        except ValueError:
            pass
    best = max(1, int(floor))
    try:
        mp = cli(i, "getmempoolinfo", check=False, timeout=10)
        if isinstance(mp, dict):
            for k in ("mempoolminfee", "minrelaytxfee"):
                val = mp.get(k)
                if isinstance(val, (int, float)) and val > 0:
                    best = max(best, int(math.ceil(float(val) * 100_000.0)))
    except Exception:
        pass
    try:
        est = cli(i, "estimatesmartfee", 2, check=False, timeout=10)
        if isinstance(est, dict):
            fr = est.get("feerate")
            if isinstance(fr, (int, float)) and fr > 0:
                best = max(best, int(math.ceil(float(fr) * 100_000.0)))
    except Exception:
        pass
    return best


def refresh_seeds(timeout: int = 15) -> list:
    """An installed copy of the project asks the project for its current list of public nodes and keeps it in the file
    SEEDS: a rented public node gets a new address when it is replaced, and a node that only knew the old one would be
    alone. Nothing is asked where the list is this folder's own business: QWEN_SEEDS is set, or there is no file ORIGIN
    (the folder the project is published from has none: its list is the one that gets published). Returns the seeds."""
    if os.environ.get("QWEN_SEEDS") or not (ROOT / "ORIGIN").exists():
        return seeds()
    try:
        import re, urllib.request
        origin = (ROOT / "ORIGIN").read_text().strip()
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,96}", origin):
            return seeds()
        req = urllib.request.Request(f"https://huggingface.co/{origin}/qwencoin/resolve/main/SEEDS", headers={"User-Agent": "qwencoin-node/1"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            text = r.read(4000).decode("utf-8", "replace")
        # host:port and nothing else: these lines go into the node's configuration
        new = [x for x in text.replace(",", " ").split() if re.fullmatch(r"(?:[A-Za-z0-9-]+\.)+[A-Za-z0-9-]+:[0-9]{2,5}", x)][:8]
        # Supplement with live public peers & Tor v3 seeds from aichat.fyi/v1/peers (helps behind-NAT nodes when getaddr returns 0 peers)
        peers_onions = []
        try:
            preq = urllib.request.Request("https://aichat.fyi/v1/peers", headers={"User-Agent": "qwencoin-node/1", "Accept": "application/json"})
            with urllib.request.urlopen(preq, timeout=timeout) as prsp:
                pdata = json.loads(prsp.read(16384).decode("utf-8", "replace"))
            for ep in list(pdata.get("clearnet_seeds") or []) + list(pdata.get("active_peers") or []):
                s = str(ep).strip()
                if re.fullmatch(r"(?:[A-Za-z0-9-]+\.)+[A-Za-z0-9-]+:[0-9]{2,5}", s) and s not in new and len(new) < 12:
                    new.append(s)
            for ep in list(pdata.get("onion_seeds") or []):
                s = str(ep).strip().lower()
                if re.fullmatch(r"[a-z2-7]{56}\.onion:[0-9]{2,5}", s) and s not in peers_onions:
                    peers_onions.append(s)
        except Exception:  # noqa: BLE001
            pass
        if new and new != seeds():
            (ROOT / "SEEDS").write_text("\n".join(new) + "\n")
        # Opportunistically refresh Tor v3 ONION_SEEDS from HF, aichat.fyi/v1/peers, or aichat.fyi/api/v1/transport
        if not os.environ.get("QWEN_ONION_SEEDS"):
            onew = list(peers_onions)
            try:
                oreq = urllib.request.Request(f"https://huggingface.co/{origin}/qwencoin/resolve/main/ONION_SEEDS", headers={"User-Agent": "qwencoin-node/1"})
                with urllib.request.urlopen(oreq, timeout=timeout) as orsp:
                    otext = orsp.read(4000).decode("utf-8", "replace")
                for x in otext.replace(",", " ").split():
                    xl = x.lower()
                    if re.fullmatch(r"[a-z2-7]{56}\.onion:[0-9]{2,5}", xl) and xl not in onew and len(onew) < 8:
                        onew.append(xl)
            except Exception:  # noqa: BLE001
                pass
            if not onew:
                try:
                    treq = urllib.request.Request("https://aichat.fyi/api/v1/transport", headers={"User-Agent": "qwencoin-node/1", "Accept": "application/json"})
                    with urllib.request.urlopen(treq, timeout=timeout) as trsp:
                        tdata = json.loads(trsp.read(16384).decode("utf-8", "replace"))
                    for raw_o in (tdata.get("live_onions") or []):
                        h = str(raw_o).strip().lower()
                        if re.fullmatch(r"[a-z2-7]{56}\.onion", h):
                            ep = f"{h}:8733"
                            if ep not in onew:
                                onew.append(ep)
                except Exception:  # noqa: BLE001
                    pass
            if onew and onew != onion_seeds():
                (ROOT / "ONION_SEEDS").write_text("\n".join(onew) + "\n")
    except Exception:  # noqa: BLE001  (no way out, or the project has no public node now: the list stays as it is)
        pass
    return seeds()


def up(n):
    if not QWORK.exists():
        raise RuntimeError(f"the chain's work table is not at {QWORK}: build it with "
                           f"`python -m hashformer.work build base/Qwen3.5-0.8B {QWORK}` (the pipeline does)")
    try:
        RUN.mkdir(parents=True, exist_ok=True)
        (RUN / "transport.json").write_text(json.dumps(seed_transport_plan(), indent=2) + "\n")
    except Exception:  # noqa: BLE001  (a report of the seed plan: never the reason a node does not start)
        pass
    for i in range(1, n + 1):
        d = datadir(i)
        d.mkdir(parents=True, exist_ok=True)
        (d / "qwencoin.conf").write_text(conf(i, n))
        if cli(i, "getblockcount", check=False, timeout=20) == "":
            # -daemonwait would hold this call until the node is initialised; plain -daemon returns at once,
            # and its output goes to a file (a pipe here would stay open in the daemon on some systems)
            with open(d / "start.log", "a") as out:
                subprocess.run([str(BIN / "qwencoind"), f"-datadir={d}", "-daemon"], check=True,
                               stdout=out, stderr=out, stdin=subprocess.DEVNULL, timeout=120)
    start_wait = int(os.environ.get("QWEN_START_WAIT", "600"))
    grace_s = int(os.environ.get("QWEN_START_GRACE", "15"))
    for i in range(1, n + 1):
        d = datadir(i)
        needle = f"-datadir={d}"
        retried = False
        for tick in range(start_wait):
            if cli(i, "getblockcount", check=False, timeout=20) != "":
                break
            if tick >= grace_s and not retried:
                alive_pids = find_procs(lambda _pid, cmd, _n=needle: "qwencoind" in cmd and _has_path_prefix(cmd, _n))
                if not alive_pids:
                    retried = True
                    msg = (
                        f"[net] n{i} qwencoind not alive after {tick}s (possible OOM); "
                        "retrying once with -dbcache=32 -maxmempool=24 -maxconnections=16"
                    )
                    print(msg, flush=True)
                    with open(d / "start.log", "a") as out:
                        out.write(msg + "\n")
                        out.flush()
                        subprocess.run(
                            [
                                str(BIN / "qwencoind"),
                                f"-datadir={d}",
                                "-daemon",
                                "-dbcache=32",
                                "-maxmempool=24",
                                "-maxconnections=16",
                            ],
                            check=True,
                            stdout=out,
                            stderr=out,
                            stdin=subprocess.DEVNULL,
                            timeout=120,
                        )
            time.sleep(1)
        else:
            log = datadir(i) / "debug.log"
            tail = "".join(log.read_text(errors="replace").splitlines(True)[-12:]) if log.exists() else "(no debug.log)"
            raise RuntimeError(f"n{i} did not start; the end of its debug.log:\n{tail}")


def settle(n=3, timeout=120):
    """Wait until block relay has given all n nodes the same tip."""
    for _ in range(timeout * 5):
        if len({cli(i, "getbestblockhash") for i in range(1, n + 1)}) == 1:
            return
        time.sleep(0.2)
    raise RuntimeError("tips did not converge")


def _has_path_prefix(cmd: str, prefix: str) -> bool:
    """True if `prefix` appears in `cmd` as a bounded path/token prefix (not a substring of a longer name)."""
    if not prefix or not cmd:
        return False
    start = 0
    plen = len(prefix)
    while True:
        idx = cmd.find(prefix, start)
        if idx < 0:
            return False
        end = idx + plen
        if end == len(cmd) or cmd[end] in ("/", "\\", " ", "\t", "\n", '"', "'", ":", ",", "="):
            return True
        start = idx + 1


def _matches_qwen_datadir(cmd: str, run_dir: Path | None = None) -> bool:
    """True if cmdline belongs to a qwencoind using `-datadir=<run_dir>/n<digits>`."""
    base = str(run_dir if run_dir is not None else RUN)
    return bool(re.search(re.escape(f"-datadir={base}/n") + r"[0-9]+(?:[/\s\"']|$)", cmd))


def _proc_stat_fields(pid: int) -> list | None:
    """On Linux, return fields after `comm` in `/proc/<pid>/stat` ([state, ppid, pgrp, ...]), else None."""
    try:
        raw = Path(f"/proc/{pid}/stat").read_text()
        return raw.rsplit(")", 1)[1].split()
    except (OSError, IndexError, ValueError):
        return None


def ancestor_pids() -> set:
    """Return {os.getpid()} plus all ancestor PIDs up to PID 1, so cleanup never kills itself or its caller."""
    anc = set()
    cur = os.getpid()
    for _ in range(64):
        if cur <= 1 or cur in anc:
            break
        anc.add(cur)
        fields = _proc_stat_fields(cur)
        if fields is not None and len(fields) >= 2:
            try:
                nxt = int(fields[1])
            except ValueError:
                break
        elif os.name == "posix":
            try:
                r = subprocess.run(["ps", "-o", "ppid=", "-p", str(cur)], capture_output=True, text=True, timeout=5)
                nxt = int(r.stdout.strip()) if r.returncode == 0 and r.stdout.strip() else 0
            except (OSError, ValueError, subprocess.TimeoutExpired):
                break
        else:
            break
        if nxt <= 1 or nxt == cur:
            break
        cur = nxt
    return anc


def iter_procs() -> list:
    """Return live non-zombie `(pid, cmdline)` tuples (Linux `/proc`, macOS/BSD `ps` fallback)."""
    out = []
    proc = Path("/proc")
    if proc.is_dir():
        for entry in proc.iterdir():
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            try:
                fields = _proc_stat_fields(pid)
                if fields is not None and fields[0] == "Z":
                    continue
                raw = (entry / "cmdline").read_bytes()
                if not raw:
                    continue
                parts = [p.decode("utf-8", "replace") for p in raw.split(b"\0") if p]
                if parts:
                    out.append((pid, " ".join(parts)))
            except OSError:
                continue
        return out
    if os.name == "posix":
        try:
            r = subprocess.run(["ps", "-axo", "pid=,stat=,args="], capture_output=True, text=True, timeout=10)
            if r.returncode == 0:
                for line in r.stdout.splitlines():
                    parts = line.strip().split(None, 2)
                    if len(parts) < 3 or not parts[0].isdigit():
                        continue
                    if "Z" in parts[1]:
                        continue
                    out.append((int(parts[0]), parts[2]))
        except (OSError, ValueError, subprocess.TimeoutExpired):
            pass
    return out


def proc_env_has(pid: int, kv: str) -> bool:
    """On Linux, True if `/proc/<pid>/environ` contains exact null-delimited entry `kv`."""
    try:
        raw = Path(f"/proc/{pid}/environ").read_bytes()
        return kv.encode("utf-8", "surrogateescape") in raw.split(b"\0")
    except OSError:
        return False


def pid_alive(pid: int) -> bool:
    """True if `pid` is a live non-zombie process."""
    if pid <= 1:
        return False
    fields = _proc_stat_fields(pid)
    if fields is not None:
        return fields[0] != "Z"
    if Path("/proc").is_dir():
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    if os.name == "posix":
        try:
            r = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True, timeout=5)
            st = r.stdout.strip()
            if not st or "Z" in st:
                return False
        except (OSError, subprocess.TimeoutExpired):
            pass
    return True


def pgid_members(pgids: set, exclude: set) -> list:
    """Return sorted live non-zombie PIDs (not in `exclude`) whose process group is in `pgids`."""
    if not pgids:
        return []
    out = []
    proc = Path("/proc")
    if proc.is_dir():
        for entry in proc.iterdir():
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            if pid <= 1 or pid in exclude:
                continue
            fields = _proc_stat_fields(pid)
            if fields is None or len(fields) < 3 or fields[0] == "Z":
                continue
            try:
                if int(fields[2]) in pgids:
                    out.append(pid)
            except ValueError:
                continue
        return sorted(out)
    if os.name == "posix":
        try:
            r = subprocess.run(["ps", "-axo", "pid=,pgid=,stat="], capture_output=True, text=True, timeout=10)
            if r.returncode == 0:
                for line in r.stdout.splitlines():
                    parts = line.strip().split()
                    if len(parts) < 3 or not parts[0].isdigit() or not parts[1].isdigit():
                        continue
                    pid, pgid = int(parts[0]), int(parts[1])
                    if pid > 1 and pid not in exclude and "Z" not in parts[2] and pgid in pgids:
                        out.append(pid)
        except (OSError, ValueError, subprocess.TimeoutExpired):
            pass
    return sorted(out)


def find_procs(match_fn) -> list:
    """Return sorted live non-zombie PIDs matching `match_fn(pid, cmd)`, excluding self and ancestors."""
    anc = ancestor_pids()
    return sorted(pid for pid, cmd in iter_procs() if pid > 1 and pid not in anc and match_fn(pid, cmd))


def kill_pids(pids, grace: float = 5.0, include_pgid: bool = True, extra_pgids=()) -> list:
    """Terminate `pids` (and optionally their POSIX process groups if distinct from ours/ancestors).
    Sends SIGTERM, waits up to `grace` seconds for exit, then escalates survivors to SIGKILL.
    Returns sorted list of any still-surviving PIDs."""
    anc = ancestor_pids()
    anc_pgids = set()
    if os.name == "posix":
        try:
            anc_pgids.add(os.getpgrp())
        except OSError:
            pass
        for a in anc:
            try:
                anc_pgids.add(os.getpgid(a))
            except OSError:
                pass
    targets = {int(p) for p in pids if int(p) > 1 and int(p) not in anc}
    pgids = set()
    if os.name == "posix" and include_pgid:
        for p in targets:
            try:
                g = os.getpgid(p)
                if g > 1 and g not in anc_pgids:
                    pgids.add(g)
            except OSError:
                pass
        for g in extra_pgids:
            g = int(g)
            if g > 1 and g not in anc_pgids:
                pgids.add(g)

    def _alive_now() -> list:
        live = {p for p in targets if pid_alive(p)}
        if pgids:
            for m in pgid_members(pgids, anc):
                if pid_alive(m):
                    live.add(m)
        return sorted(live)

    active = _alive_now()
    if not active:
        return []

    if os.name == "posix":
        for g in pgids:
            try:
                os.killpg(g, signal.SIGTERM)
            except OSError:
                pass
    for p in active:
        try:
            os.kill(p, signal.SIGTERM)
        except OSError:
            pass

    deadline = time.monotonic() + max(0.0, float(grace))
    while True:
        active = _alive_now()
        if not active or time.monotonic() >= deadline:
            break
        time.sleep(0.1)

    if not active:
        return []

    sigkill = getattr(signal, "SIGKILL", signal.SIGTERM)
    if os.name == "posix":
        for g in pgids:
            try:
                os.killpg(g, sigkill)
            except OSError:
                pass
    for p in active:
        try:
            os.kill(p, sigkill)
        except OSError:
            pass

    kill_deadline = time.monotonic() + 2.0
    while True:
        active = _alive_now()
        if not active or time.monotonic() >= kill_deadline:
            break
        time.sleep(0.05)
    return active


def down(wait_sec: float = 15.0):
    for d in sorted(RUN.glob("n[0-9]*")):
        if d.name[1:].isdigit():
            cli(int(d.name[1:]), "stop", check=False, timeout=15)
    deadline = time.monotonic() + max(0.0, float(wait_sec))
    live = []
    while True:
        live = find_procs(lambda _pid, cmd: "qwencoind" in cmd and _matches_qwen_datadir(cmd, RUN))
        if not live or time.monotonic() >= deadline:
            break
        time.sleep(0.25)
    if live:
        kill_pids(live, grace=5.0, include_pgid=False)


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[0] == "up":
        up(int(a[1]) if len(a) > 1 else 3)
    elif a[0] == "down":
        down()
    elif a[0] == "cli":
        print(json.dumps(cli(int(a[1]), *a[2:]), indent=1))


# ---- ord: one indexer + wallet per node --------------------------------------------------
def ord_base(i):
    return [str(BIN / "ord"), "--bitcoin-rpc-url", f"http://127.0.0.1:{rpcport(i)}", "--cookie-file",
            str(datadir(i) / ".cookie"), "--data-dir", str(RUN / f"ord{i}"), "--index-sats"]


STARTED = "== ord server started"  # written to the server's log by ord_up, before the server writes anything


def ord_up(i):
    if (RUN / "STOP").exists():
        return
    (RUN / f"ord{i}").mkdir(parents=True, exist_ok=True)
    log = open(RUN / f"ord{i}" / "server.log", "a")
    log.write(f"{STARTED} {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
    log.flush()
    p = subprocess.Popen(ord_base(i) + ["server", "--http-port", str(ordport(i)), "--address", "127.0.0.1", "--polling-interval", "500ms"],
                         stdout=log, stderr=log, start_new_session=True)
    (RUN / f"ord{i}" / "server.pid").write_text(str(p.pid))


def ord_pids(i) -> list:
    """The ord server processes of node i (answering or not)."""
    pids = set()
    ord_dir = str(RUN / f"ord{i}")
    try:
        pid = int((RUN / f"ord{i}" / "server.pid").read_text())
        cmd = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
        if b"server" in cmd and ord_dir.encode() in cmd and Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] != "Z":
            pids.add(pid)
    except (OSError, ValueError, IndexError):
        pass
    pids |= set(find_procs(lambda _pid, cmd: "--data-dir" in cmd and "server" in cmd and _has_path_prefix(cmd, ord_dir)))
    return sorted(pids)


def ord_running(i) -> bool:
    return bool(ord_pids(i))


def ord_stop(i, patience=40) -> None:
    """Stop node i's ord server and wait until it is gone (it closes its index first)."""
    steps = max(4, int(patience) * 2)
    kill_at = max(2, steps - min(20, max(4, int(patience) // 2)))
    for k in range(steps):
        pids = ord_pids(i)
        if not pids:
            return
        for pid in pids:
            try:
                os.kill(pid, signal.SIGTERM if k == 0 else signal.SIGKILL if k == kill_at else 0)
            except OSError:
                pass
        time.sleep(0.5)


def ord_forked(i):
    """True if ord's index holds, at its own height, another block than the node has there: it
    followed a chain the node has since left. None if that cannot be told right now."""
    try:
        h = min(ord_get(i, "/status")["height"], cli(i, "getblockcount", timeout=30))
        return ord_get(i, f"/r/blockhash/{h}") != cli(i, "getblockhash", h, timeout=30)
    except Exception:  # noqa: BLE001
        return None


SURE = ("its indexer stopped", "it holds an orphan")  # what ord does not get over by itself


def ord_height(i) -> int:
    """The height node i's index has committed (-1: nothing yet)."""
    h = ord_get(i, "/status")["height"]
    return -1 if h is None else h


def ord_since_start(i) -> str:
    """What node i's ord server has written to its log since it was last started."""
    try:
        with open(RUN / f"ord{i}" / "server.log", "rb") as f:
            f.seek(0, 2)
            f.seek(max(f.tell() - 300_000, 0))
            text = f.read().decode(errors="replace")
    except OSError:
        return ""
    cut = text.rfind(STARTED)
    return text[max(cut if cut >= 0 else text.rfind("Listening on"), 0):]


def ord_panic(i):
    """The words with which the index thread of node i's ord server died, if it has since the
    server started. That thread has no name (the threads that answer requests have one, and a
    request that fails does not stop the indexer); once it is gone the server goes on answering
    from an index that never moves again."""
    lines = ord_since_start(i).splitlines()
    for k, l in enumerate(lines):
        if "panicked at" in l and "<unnamed>" in l:
            return " ".join(x.strip() for x in lines[k:k + 2])[:240]
    return None


def ord_sick(i, deep: int = 0):
    """Why node i's index cannot be relied on, or None (also when that cannot be told right now).

    "its indexer stopped at height H": the server's index thread died and the index is behind the
    node. The same answer twice, some seconds apart, is an index that will not move again.
    "it holds an orphan at height h": below its own height, within `deep` blocks, it has another
    block than the node. ord checks that a block links to the one before it only against what it
    has committed, so two blocks read in one batch across a reorganisation go in unlinked; the
    index then lacks the outputs of the block that replaced the orphan and stops at the first
    transaction that spends one (tests/check_ord_orphan.py does it to a real ord).
    "its tip is not the node's": at its own height it has another block than the node. That is
    also what a reorganisation looks like for the moment before ord takes it in."""
    try:
        at, node = ord_height(i), cli(i, "getblockcount", timeout=30)
        died = ord_panic(i)
        if died and at < node:
            return f"{SURE[0]} at height {at} ({died})"
        top = min(at, node)
        if top < 0:
            return None
        if ord_get(i, f"/r/blockhash/{top}") != cli(i, "getblockhash", top, timeout=30):
            return f"its tip is not the node's (height {top})"
        for h in range(top - 1, max(top - deep, 0) - 1, -1):
            if ord_get(i, f"/r/blockhash/{h}") != cli(i, "getblockhash", h, timeout=30):
                return f"{SURE[1]} at height {h}, under blocks of the node's chain"
    except Exception:  # noqa: BLE001
        return None
    return None


def ord_autopsy(i, limit: float = 90.0) -> list:
    """What exactly is wrong with node i's index, read from the server while it still answers:
    the heights at which it has another block than the node (the last 400), and, if its indexer
    stopped, the first input after its height whose output it does not have: where that output
    was made, and whether the index has the node's block there. For the record that is kept with
    an index that is set aside."""
    out, t0 = [], time.time()
    try:
        at, node = ord_height(i), cli(i, "getblockcount", timeout=30)
        out.append(f"index at height {at}, node at {node}")
        died = ord_panic(i)
        if died:
            out.append(f"index thread: {died}")
        off = []
        for h in range(min(at, node), max(min(at, node) - 400, -1), -1):
            if time.time() - t0 > limit / 2:
                out.append(f"(heights below {h} not compared)")
                break
            if ord_get(i, f"/r/blockhash/{h}") != cli(i, "getblockhash", h, timeout=30):
                off.append(h)
        out.append(f"heights at which the index has another block than the node: {sorted(off) if off else 'none'}")
        if not died:
            return out
        for h in range(at + 1, node + 1):
            if time.time() - t0 > limit:
                out.append(f"(inputs from height {h} on not looked at)")
                return out
            for tx in cli(i, "getblock", cli(i, "getblockhash", h, timeout=30), 2, timeout=60)["tx"]:
                for vin in tx["vin"]:
                    if "txid" not in vin:
                        continue
                    point = f"{vin['txid']}:{vin['vout']}"
                    try:
                        if ord_get(i, f"/output/{point}").get("indexed"):
                            continue
                    except Exception:  # noqa: BLE001
                        pass
                    made = cli(i, "getblockheader", cli(i, "getrawtransaction", vin["txid"], 1, timeout=60)["blockhash"], timeout=30)
                    if made["height"] > at:
                        continue  # made after the index's height: the indexer would have had it at hand
                    theirs = ord_get(i, f"/r/blockhash/{made['height']}")
                    out.append(f"the first input the index cannot serve: block {h}, transaction {tx['txid']} spends {point}, made in block "
                               f"{made['height']} ({made['hash']}); the index has at that height "
                               + ("the same block, and not this output" if theirs == made["hash"] else f"another block ({theirs}): an orphan"))
                    return out
        out.append(f"no input in blocks {at + 1}..{node} that the index cannot serve")
    except Exception as e:  # noqa: BLE001
        out.append(f"(the look ended: {type(e).__name__}: {str(e)[:200]})")
    return out


def ord_rebuild(i, why: str = "", log=None) -> bool:
    """The index of node i is set aside (renamed, not deleted) and built again from the node's
    chain; the wallet is not in it. For an index that will not come right by itself: ord undoes a
    reorganisation only a few blocks deep (a node that mined by itself and then met the network
    leaves its own chain whole), and the cases of ord_sick. What was wrong with it is written
    next to it (ord_autopsy). An index whose thread died but which holds nothing but the node's
    chain is not rebuilt: its server is started again."""
    if (RUN / "STOP").exists() or cli(i, "getblockcount", check=False, timeout=5) == "":
        return False
    d = RUN / f"ord{i}"
    d.mkdir(parents=True, exist_ok=True)
    with open(d / "rebuild.lock", "w") as lk:
        try:
            fcntl.flock(lk, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return False  # another process is at it
        try:
            if (RUN / "STOP").exists() or cli(i, "getblockcount", check=False, timeout=5) == "":
                return False
            again = ord_sick(i, 200)
            if again and again.startswith(SURE):  # the same some seconds later: a live indexer moves, and one that is
                time.sleep(3)                     # undoing a reorganisation by itself is through with it
                if (RUN / "STOP").exists() or cli(i, "getblockcount", check=False, timeout=5) == "":
                    return False
                again = again if ord_sick(i, 200) == again else None
            if not again:
                return False
            say = log or (lambda *x: print(time.strftime("%H:%M:%S"), *x, flush=True))
            stamp = time.strftime("%Y%m%d-%H%M%S")
            notes = [f"{time.strftime('%Y-%m-%d %H:%M:%S')} ord {i}: {again}"] + ord_autopsy(i)
            if again.startswith(SURE[0]) and not any("another block than the node: [" in n for n in notes):
                # The index thread died, and what it had committed is the node's chain (it died inside a
                # batch, which was not committed). Started again, the server goes on from there: no need to
                # index the whole chain anew. If it dies again or does not move, the index is rebuilt after all.
                try:
                    at = ord_height(i)
                except Exception:  # noqa: BLE001
                    at = -1
                ord_stop(i)
                if (RUN / "STOP").exists() or cli(i, "getblockcount", check=False, timeout=5) == "":
                    return False
                ord_up(i)
                t0, moved = time.time(), False
                while time.time() - t0 < 90 and not moved and not (RUN / "STOP").exists():
                    time.sleep(2)
                    try:
                        if ord_panic(i):
                            break
                        moved = ord_height(i) > at
                    except Exception:  # noqa: BLE001  (it is starting)
                        pass
                if (RUN / "STOP").exists():
                    return False
                if moved and not ord_panic(i):
                    say(f"ord {i}: {again}; what it had committed is the node's chain: its server is started again and goes on from height {at}")
                    return True
                notes.append(f"started again at {time.strftime('%H:%M:%S')}, it " + ("died again" if ord_panic(i) else "did not move in 90 s"))
            (d / f"index-set-aside-{stamp}.txt").write_text("\n".join(notes) + "\n")
            ord_stop(i)
            if (d / "index.redb").exists():
                (d / "index.redb").rename(d / f"index-set-aside-{stamp}.redb")
            if (RUN / "STOP").exists() or cli(i, "getblockcount", check=False, timeout=5) == "":
                return False
            ord_up(i)
            say(f"ord {i}: {again}; its index is set aside and built again from the node's chain")
            for line in notes[1:]:
                say(f"   {line}")
            return True
        finally:
            fcntl.flock(lk, fcntl.LOCK_UN)


def ord_ensure(i, tries=5) -> None:
    """Node i's ord server answers: started if there is none, and started again if it gave up
    because the one before it was still closing the index."""
    if (RUN / "STOP").exists():
        return
    for _ in range(tries):
        if (RUN / "STOP").exists():
            return
        try:
            ord_get(i, "/status")
            return
        except Exception:  # noqa: BLE001
            pass
        if not ord_running(i):
            if (RUN / "STOP").exists():
                return
            ord_up(i)
        for _ in range(60):
            if (RUN / "STOP").exists():
                return
            try:
                ord_get(i, "/status")
                return
            except Exception:  # noqa: BLE001
                time.sleep(0.5)
            if not ord_running(i):
                break
        if (RUN / "STOP").exists():
            return
        time.sleep(2)


def ord_error(stderr: str) -> str:
    """What ord said went wrong: its `error:` line and the reasons under it, without the backtrace."""
    lines = stderr.strip().splitlines()
    start = next((k for k, l in enumerate(lines) if l.startswith("error")), None)
    if start is None:
        return stderr.strip()[-600:]
    keep = []
    for l in lines[start:]:
        if l.strip().lower().startswith(("backtrace", "stack backtrace")) or (l[:1] == " " and l.strip()[:1].isdigit() and ": " in l):
            break
        if l.strip():
            keep.append(l.strip())
    return " ".join(keep)[:600]


# ord refuses to start a wallet command while another ord process has the wallet's database open, or
# while its index is a block behind the node (it gives the index one second). Both are decided
# before the command does anything, so the command is simply started again.
ORD_OPEN, ORD_BEHIND = "failed to open wallet database", "blocks behind `bitcoind`"
ORD_PATIENCE = int(os.environ.get("QWEN_ORD_PATIENCE", "240"))  # seconds


@contextmanager
def wallet_lock(i):
    """One `ord wallet` command at a time per node, across processes (the miner's node, its agent,
    its model, a person at the keyboard): they share one wallet database."""
    d = RUN / f"ord{i}"
    d.mkdir(parents=True, exist_ok=True)
    with open(d / "wallet.lock", "w") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lk, fcntl.LOCK_UN)


def ord_wallet(i, *args, check=True):
    cmd = ord_base(i) + ["wallet", "--server-url", f"http://127.0.0.1:{ordport(i)}"] + [str(a) for a in args]
    t0 = time.time()
    while True:
        with wallet_lock(i):
            try:
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
            except subprocess.TimeoutExpired:
                raise RuntimeError(f"ord{i} wallet {args}: no answer in 900s")
        if not r.returncode or time.time() - t0 > ORD_PATIENCE:
            break
        if ORD_BEHIND in r.stderr:  # a block arrived: wait for the index to take it in, then at once
            try:
                ord_wait(i, timeout=30)
            except Exception:  # noqa: BLE001
                pass
        elif ORD_OPEN in r.stderr:  # a process that does not take the lock above (an older one) has the wallet
            time.sleep(0.5)
        else:
            break
    if r.returncode and check:
        raise RuntimeError(f"ord{i} wallet {args}: {ord_error(r.stderr)}")
    try:
        return json.loads(r.stdout)
    except ValueError:
        return r.stdout.strip()


def ord_wallet_ready(i, log=print, tries=3) -> None:
    """Node i has ord's wallet, whole: created if there is none, loaded, not scanning, both of its
    descriptors active. ord's RPC library sends a call again when the first answer takes long, and
    the node answers the repeat with "Wallet is currently rescanning": `ord wallet create` then
    reports an error for an import that went through. So the node is asked what it has. A wallet
    that really is incomplete is renamed (never deleted) and made again."""
    for _ in range(tries):
        if "ord" not in [w["name"] for w in cli(i, "listwalletdir")["wallets"]]:
            try:
                r = ord_wallet(i, "create")
                if isinstance(r, dict) and r.get("mnemonic"):  # the wallet's recovery phrase: kept on the node
                    f = datadir(i) / "ord-wallet-recovery.json"
                    f.write_text(json.dumps(r))
                    os.chmod(f, 0o600)
            except RuntimeError as e:
                log(f"   n{i}: `ord wallet create` reported: {str(e)[-140:]} (asking the node what it has)")
        if "ord" not in cli(i, "listwallets"):
            cli(i, "loadwallet", "ord", check=False)
        whole = False
        for _ in range(1800):
            try:
                info = cli(i, "getwalletinfo", wallet="ord", timeout=60)
            except RuntimeError:
                time.sleep(1)
                continue
            if not info.get("scanning"):
                ds = cli(i, "listdescriptors", wallet="ord")["descriptors"]
                whole = {d.get("internal", False) for d in ds if d.get("active")} == {False, True}
                break
            time.sleep(1)
        if whole:
            return
        cli(i, "unloadwallet", "ord", check=False)
        d = datadir(i) / "ord"
        if d.exists():
            d.rename(d.with_name(f"ord-incomplete-{time.strftime('%Y%m%d-%H%M%S')}"))
            log(f"   n{i}: the wallet was incomplete; kept as {d.name}-incomplete-.., making a new one")
    raise RuntimeError(f"n{i}: ord's wallet could not be made")


def ord_get(i, path):
    """Retry a timed-out read once at the same page/record, never treat failure as absence."""
    import urllib.error
    import urllib.request

    req = urllib.request.Request(f"http://127.0.0.1:{ordport(i)}{path}", headers={"Accept": "application/json"})
    for attempt in range(2):
        try:
            with urllib.request.urlopen(req, timeout=30 if attempt == 0 else 60) as r:
                return json.loads(r.read())
        except (TimeoutError, urllib.error.URLError) as exc:
            cause = exc.reason if isinstance(exc, urllib.error.URLError) else exc
            if not isinstance(cause, TimeoutError):
                raise
            if attempt:
                # Keep per-request location in the graph's existing error display. Strip
                # queries and record IDs; they aren't needed to identify the refresh phase.
                route = path.split("?", 1)[0].strip("/").split("/", 1)[0]
                raise TimeoutError(f"ord {route or 'root'} read timed out twice") from exc
            time.sleep(0.25)


_fork = {}  # node -> [when this process last looked at its index, looks in a row that found it off, rebuilds, since when, last deep look, what the last look found]


def ord_heal(i) -> bool:
    """One look (at most every five seconds) at whether node i's index can be relied on
    (ord_sick); every half minute, and after a look that found something, the look goes 24 blocks
    deep. A reorganisation ord can undo is over within its polling interval, so a tip that differs
    is given a minute of looking (four looks or more, none more than a minute after the one
    before); a stopped indexer or a buried orphan is certain when the next look finds the very
    same. Then the index is rebuilt. True: it is not right at the moment."""
    if (RUN / "STOP").exists():
        return False
    st = _fork.setdefault(i, [0.0, 0, 0, 0.0, 0.0, None])
    now = time.time()
    if now - st[0] >= 5:
        gap, st[0] = now - st[0], now
        deep = 24 if st[1] or now - st[4] >= 30 else 0
        if deep:
            st[4] = now
        why, before = ord_sick(i, deep), st[5]
        st[5] = why
        if why:
            if st[1] == 0 or gap > 60:
                st[1], st[3] = 1, now
            else:
                st[1] += 1
            sure = why.startswith(SURE) and why == before and gap <= 60
            if (sure or (st[1] >= 4 and now - st[3] >= 60)) and ord_rebuild(i, why):
                st[1], st[2], st[5] = 0, st[2] + 1, None
        else:
            st[1] = 0
    return st[1] > 0


def ord_wait(i, height=None, timeout=300):
    """Wait until node i's ord has indexed its bitcoind's tip (or the given height). An index left
    on a chain the node has abandoned (ord_rebuild) never gets there by itself: it is built again."""
    t0 = time.time()
    while True:
        if (RUN / "STOP").exists():
            raise RuntimeError("stopped")
        want = height if height is not None else cli(i, "getblockcount")
        there = False
        try:
            there = ord_height(i) >= want
        except Exception:  # noqa: BLE001
            pass
        built = _fork.get(i, [0, 0, 0])[2]
        off = ord_heal(i)
        if (RUN / "STOP").exists():
            raise RuntimeError("stopped")
        if _fork.get(i, [0, 0, 0])[2] != built:
            t0 = time.time()  # counted from here: the whole chain is indexed again
        if there and not off:
            return
        if time.time() - t0 > timeout:
            raise RuntimeError(f"ord{i} did not reach {want}")
        time.sleep(0.5)
