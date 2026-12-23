"""A public node of the chain on a rented RunPod pod: the meeting point that nodes behind
routers dial out to.

    python tools/runpod.py seed [LOGS]     rent one pod (or go on with the one this account has), start
                                           a node on it, point this machine's nodes at it
    python tools/runpod.py inventory       inspect AIChat and seed candidates without changing peer or Pod state
    python tools/runpod.py status [LOGS]   the pod, its price, its address, who is connected, what it printed last
    python tools/runpod.py logs [LOGS]     the last 200 lines its container printed
    python tools/runpod.py down [LOGS]     terminate the recorded pod (network storage is separate)

The pod downloads the node from the project's Hugging Face repository (so that has to be
published first) and runs tools/seed.sh: one qwencoind with its ord and a miner, listening on
8733, and the chain's public pages (ord's explorer, the graph as a read-only site: tools/web.py)
on its HTTP port, which RunPod's proxy serves as https://POD-8080.proxy.runpod.net/ (the file WEB
has the address). Container disk is ephemeral. The default GPU request uses a 50 GB volume
at /workspace. RunPod maps the port to a public address, which is written
to the file SEEDS (here, next to go.cmd and in the project's repository, so that a copy of the
repository dials it) and given to the running nodes at once. For a locally verified deployment, `status` updates the
address when its port mapping changes. A Pod discovered by name is for inspection only.

A domain for the pages. RunPod gives a pod random outside ports, never 80 or 443, so a domain cannot point at
it; a Cloudflare tunnel can: the pod dials out to Cloudflare, which serves the domain. With a file
cloudflare_tunnel.txt on this machine (Documents, the home folder or next to go.cmd; the tunnel's token on
its first line, the domain on its second) the pod runs cloudflared with that token, the pages call
themselves by the domain (given in the file, or as the tunnel's own configuration names it), and the file WEB
names https://DOMAIN. The token goes to RunPod inside the pod's start command and nowhere else; it is never
printed or logged. A changed token or domain reaches the pod when it is replaced (`seed down`, then `seed`).

The pod follows the project: every ten minutes it looks at the code in the project's repository, and when that
has changed (a `publish`, or `seed` again) its ord, miner and pages start again from it. Its node keeps
running, so the chain it has synced stays; a change to the startup script never replaces an existing pod automatically.

The RunPod key is read on this machine and goes to api.runpod.io only: $RUNPOD_API_KEY, or
runpod_key.txt in Documents or the home folder (Linux home, or a Windows user's home as WSL
sees it), or next to go.cmd. Renting costs money on that
account. The compute rate is checked after creation, so SEED_MAX_USD_HOUR is not a pre-spend
guarantee. SEED_RENT=0 (go.cmd follow) forbids renting. Recovered pods are never automatically
terminated. With SEED_NETWORK_VOLUME_ID, use an existing network volume instead of the local
volume. SEED_VOLUME_GB=0 without a network volume explicitly selects ephemeral storage.
"""
import base64, ipaddress, json, os, re, shlex, socket, sys, time, urllib.error, urllib.parse, urllib.request
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
API = "https://api.runpod.io/v2"
SEEN = {}  # Only status metadata. Pod responses contain env, encoded commands and tunnel credentials.
HUB = os.environ.get("HF_ENDPOINT", "https://huggingface.co").rstrip("/")
NAME = "qwencoin-seed"
IMAGE = "python:3.12-slim"
PORT = 8733
STATUS = 8080  # the pod serves a small status page here, reached through RunPod's HTTP proxy (no API permission needed)
PROXY = os.environ.get("RUNPOD_PROXY", "https://{id}-{port}.proxy.runpod.net")
VERSION = 5  # Existing boot scripts aren't upgraded in place. Never replace a Pod just for this marker.
BOOK = ROOT / "seed-pod.json"  # the pod this folder rented (not in run/, which is set aside when the chain changes)
# What is asked for, in this order, until one comes up. A small CPU pod would do for a node, but the ones rented
# on 2026-11-13 sat in "Initializing" for minutes without a line of log, so GPU pods come first: they start in
# under a minute and always have a public address. SEED_KIND=cpu|gpu|any chooses; SEED_MAX_USD_HOUR checks the returned rate.
GPUS = ["NVIDIA RTX A2000", "NVIDIA RTX 2000 Ada Generation", "NVIDIA RTX A4000", "NVIDIA RTX 4000 Ada Generation", "NVIDIA RTX A4500",
        "NVIDIA RTX A5000", "Tesla T4", "NVIDIA L4", "NVIDIA GeForce RTX 3080", "NVIDIA GeForce RTX 3080 Ti", "NVIDIA GeForce RTX 3090",
        "NVIDIA GeForce RTX 4080", "NVIDIA A40", "NVIDIA RTX A6000", "NVIDIA GeForce RTX 4090"]
CPUS = [("cpu5c", 4), ("cpu3c", 4), ("cpu5g", 2), ("cpu3g", 2)]
MAX_USD_HOUR = float(os.environ.get("SEED_MAX_USD_HOUR", "0.60"))
VOLUME_MOUNT = os.environ.get("SEED_VOLUME_MOUNT", "/workspace").strip() or "/workspace"
NETWORK_VOLUME_ID = os.environ.get("SEED_NETWORK_VOLUME_ID", "").strip()
CLIENT = "qwencoin-seed/1"

# What the pod runs. Everything it prints is its log (`logs` reads it). It never exits by itself: a
# failure stays readable until this script, on the owner's machine, has read it and terminated the pod.
POD = r'''mkdir -p /status
exec > >(tee -a /status/log) 2>&1
stay() { echo "SEED FAILED: $*"; sleep infinity; }
TUNNEL_TOKEN='@TUNNEL@'; WEB_DOMAIN='@DOMAIN@'
echo "seed: $(date -u +%FT%TZ), $(nproc) cpus, $(awk '/MemTotal/ {printf "%.1f", $2 / 1048576}' /proc/meminfo) GB, $(python3 -V)"
# Mapped address for QWEN_EXTERNAL only. It is written to /tmp/qwen-external (mode 600), never
# into /status, and it is not printed (the seed log is /status/log). /status/address is a stub.
python3 - <<'PY' &
import http.client, ipaddress, json, os, re, time
port = "@PORT@"
def address(ip, mapped):
    try:
        host = ipaddress.IPv4Address(ip)
        if isinstance(ip, str) and host.is_global and not host.is_multicast and 0 < int(mapped) <= 65535:
            return "%s:%d" % (ip, int(mapped))
    except (TypeError, ValueError):
        pass
    return ""
def from_api():
    k, pid = os.environ.get("RUNPOD_API_KEY"), os.environ.get("RUNPOD_POD_ID", "")
    if not k or not re.fullmatch(r"[A-Za-z0-9_-]+", pid):
        return ""
    conn = http.client.HTTPSConnection("api.runpod.io", timeout=20)
    try:
        conn.request("GET", "/v2/pods/" + pid, headers={"Authorization": "Bearer " + k})
        response = conn.getresponse()
        if response.status != 200:
            return ""
        pod = json.load(response)
    finally:
        conn.close()
    if pod.get("id") != pid or pod.get("status") != "RUNNING":
        return ""
    for p in (pod.get("runtime") or {}).get("ports") or []:
        if str(p.get("private")) == port and p.get("type", "").lower() == "tcp":
            addr = address(p.get("ip"), p.get("public"))
            if addr:
                return addr
    return ""
def write_private(addr):
    path, tmp = "/tmp/qwen-external", "/tmp/qwen-external.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (addr or "").encode())
    finally:
        os.close(fd)
    os.replace(tmp, path)
    os.chmod(path, 0o600)
def write_public():
    open("/status/address.tmp", "w").write(json.dumps({"ok": True, "at": int(time.time())}))
    os.replace("/status/address.tmp", "/status/address")
while True:
    ip, mapped = os.environ.get("RUNPOD_PUBLIC_IP", ""), os.environ.get("RUNPOD_TCP_PORT_" + port, "")
    addr = address(ip, mapped)
    if not addr:
        try:
            addr = from_api() or ""
        except Exception:
            addr = ""
    write_private(addr)
    write_public()
    time.sleep(15)
PY
for k in 1 2 3 4 5 6 7 8 9 10 11 12; do [ -f /tmp/qwen-external ] && break; sleep 1; done
ADDR=$(python3 -c "print(open('/tmp/qwen-external').read().strip())" 2>/dev/null || true)
(apt-get -qq update && apt-get -qq install -y --no-install-recommends procps tor) >/dev/null 2>&1 || echo "seed: procps/tor not installed (only stopping by hand or onion seed needs them)"
if command -v tor >/dev/null 2>&1; then
  mkdir -p /qwencoin/run/tor/data && chmod 700 /qwencoin/run/tor/data
  cat > /qwencoin/run/tor/torrc.daemon <<'TORRC'
DataDirectory /qwencoin/run/tor/data
SocksPort 127.0.0.1:9050
ControlPort 127.0.0.1:9051
CookieAuthentication 1
CookieAuthFile /qwencoin/run/tor/control_auth_cookie
TORRC
  (tor -f /qwencoin/run/tor/torrc.daemon >/qwencoin/run/tor/daemon.log 2>&1 &)
  for k in 1 2 3 4 5 6 7 8 9 10; do [ -f /qwencoin/run/tor/control_auth_cookie ] && break; sleep 1; done
  echo "seed: local Tor daemon started (SocksPort 9050, ControlPort 9051)"
fi
pip install -q --no-input --root-user-action=ignore numpy huggingface_hub || stay "pip could not install numpy and huggingface_hub"
python3 - <<'PY' || stay "the project could not be downloaded from @HUB@/@REPO@"
import time
from huggingface_hub import snapshot_download
for k in range(6):
    try:
        snapshot_download("@REPO@", local_dir="/qwencoin", ignore_patterns=["qwensha/*", "logs/*"])
        break
    except Exception as e:
        print("seed: download:", type(e).__name__, str(e)[:300], flush=True)
        if k == 5:
            raise
        time.sleep(20)
PY
cd /qwencoin || stay "no /qwencoin"
echo "seed: the project is here ($(du -sh . 2>/dev/null | cut -f1))"
rm -f SEEDS
DATA_DIR=@DATA_DIR@
VOLUME_MOUNT=@MOUNT@
if [ -n "$VOLUME_MOUNT" ]; then
  [ -d "$VOLUME_MOUNT" ] || stay "configured volume directory is missing"
fi
if [ "$DATA_DIR" != "/qwencoin/run" ]; then
  mkdir -p "$DATA_DIR" || stay "data directory is unavailable"
  export QWEN_RUN="$DATA_DIR"
  if [ -d /qwencoin/run ] && [ ! -L /qwencoin/run ]; then
    cp -an /qwencoin/run/. "$DATA_DIR/" || stay "could not migrate the data directory"
    mv /qwencoin/run /qwencoin/run.before-mount || stay "could not preserve the original directory"
  fi
  ln -sfn "$DATA_DIR" /qwencoin/run || stay "could not link data directory"
  echo "seed: data directory active at $DATA_DIR"
else
  mkdir -p /qwencoin/run
fi
[ -n "@MINE_TO@" ] && [ ! -f run/addrs.json ] && echo '{"1": "@MINE_TO@"}' > run/addrs.json
[ -n "$ADDR" ] && export QWEN_EXTERNAL="$ADDR"
[ -n "$WEB_DOMAIN" ] && echo "$WEB_DOMAIN" > run/WEBNAME   # what the pages call themselves (tools/web.py reads it)
export QWEN_SEEDS=none   # this is the public node: the others dial it
export QWEN_ONION_SEED=1 # expose Tor v3 .onion P2P (:8733) + HTTP/Graph (:8080) seed listener
echo "seed: starting the node"
QWEN_MINE_WAIT=1800 AGENTS=0 QWEN_ONION_SEED=1 bash tools/seed.sh || stay "the node did not start"
[ -s /qwencoin/run/ONION_SEED ] && cp /qwencoin/run/ONION_SEED /status/onion_seed 2>/dev/null || true
echo "seed: UP"
if [ -n "$TUNNEL_TOKEN" ]; then  # the pages under a domain: this pod dials out to Cloudflare, which serves it
  echo "seed: a tunnel to Cloudflare for the pages${WEB_DOMAIN:+ (https://$WEB_DOMAIN)}"
  python3 -c "
import os, urllib.request
urllib.request.urlretrieve('https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64', '/usr/local/bin/cloudflared')
os.chmod('/usr/local/bin/cloudflared', 0o755)" || echo "seed: cloudflared could not be downloaded; no tunnel"
  if [ -x /usr/local/bin/cloudflared ]; then
    export TUNNEL_TOKEN
    (while true; do /usr/local/bin/cloudflared tunnel --no-autoupdate run > /tmp/tunnel.log 2>&1; sleep 10; done) &
    (for k in $(seq 1 40); do sleep 3; n=$(grep -c "Registered tunnel connection" /tmp/tunnel.log 2>/dev/null || true)
       if [ "${n:-0}" -ge 1 ]; then
         # the hostname Cloudflare routes to this tunnel, as its configuration says: the pages' name, if none was given
         # (cloudflared prints that configuration a moment after its first connection: it is waited for, half a minute at most)
         H=""; for j in $(seq 1 15); do
           H=$(grep -o 'hostname[^,}]*' /tmp/tunnel.log | head -1 | tr -d '\\": ' | sed 's/^hostname//'); [ -n "$H" ] && break; sleep 2
         done
         if [ -z "$WEB_DOMAIN" ] && echo "$H" | grep -Eq '^([a-z0-9-]+\.)+[a-z]{2,}$'; then echo "$H" > /qwencoin/run/WEBNAME; fi
         echo "seed: the tunnel is connected to Cloudflare${H:+ (it serves $H)}"; exit 0; fi; done
     echo "seed: the tunnel did not connect: $(grep -i -E "ERR|not valid|unauthorized" /tmp/tunnel.log | tail -1 | cut -c1-160)") &
  fi
fi
# The pod follows the project. Every ten minutes it takes the project's code as the repository has it now; when that is
# other code than its helpers run from, ord, the miner and the pages start again from it. The node itself keeps running,
# with the chain it has. (The node's programs and the work table are not touched: those come with a new pod.)
(while true; do sleep 600
   python3 - <<'PY' || { echo "seed: the project's code could not be looked at; again in ten minutes"; continue; }
from huggingface_hub import snapshot_download
snapshot_download("@REPO@", local_dir="/qwencoin", allow_patterns=["tools/*", "qwencoin_runner/*", "graph/*", "rails/*", "hashformer/*", "leanify/*", "tests/*"])
PY
   if ! command -v tor >/dev/null 2>&1; then
     (apt-get -qq update && apt-get -qq install -y --no-install-recommends tor) >/dev/null 2>&1 || true
   fi
   if command -v tor >/dev/null 2>&1 && ! [ -f /qwencoin/run/tor/control_auth_cookie ]; then
     mkdir -p /qwencoin/run/tor/data && chmod 700 /qwencoin/run/tor/data
     cat > /qwencoin/run/tor/torrc.daemon <<'TORRC'
DataDirectory /qwencoin/run/tor/data
SocksPort 127.0.0.1:9050
ControlPort 127.0.0.1:9051
CookieAuthentication 1
CookieAuthFile /qwencoin/run/tor/control_auth_cookie
TORRC
     (tor -f /qwencoin/run/tor/torrc.daemon >/qwencoin/run/tor/daemon.log 2>&1 &)
     sleep 2
   fi
   if python3 tools/chain.py stale-helpers || ([ -f tools/tor_seed.py ] && ! [ -s /qwencoin/run/ONION_SEED ] && command -v tor >/dev/null 2>&1); then
     command -v pkill >/dev/null 2>&1 || { echo "seed: the project's code has changed, but procps is not here: it is used from the pod's next start"; continue; }
     echo "seed: the project's code has changed: ord, the miner, the onion seed and the pages start again from it (the node keeps running)"
     touch /tmp/seed-updating; pkill -f "tools/chain.py watch" || true
     python3 tools/chain.py stop-helpers && QWEN_MINE_WAIT=1800 AGENTS=0 QWEN_ONION_SEED=1 bash tools/seed.sh || echo "seed: not everything started again; the next look is in ten minutes"
     [ -s /qwencoin/run/ONION_SEED ] && cp /qwencoin/run/ONION_SEED /status/onion_seed 2>/dev/null || true
     rm -f /tmp/seed-updating
     echo "seed: UP again, from the project's code as it is now"
   fi
 done) &
while true; do
  while [ -f /tmp/seed-updating ]; do sleep 2; done
  python3 -u tools/chain.py watch; echo "seed: watch ended; again in 10s"; sleep 10
done
'''


def key() -> str | None:
    k = os.environ.get("RUNPOD_API_KEY", "").strip()
    if k:
        return k
    home, names = Path.home(), ("runpod_key.txt", ".runpod_key", "runpod.key")
    places = [home / "Documents" / n for n in names] + [home / n for n in names] + [ROOT / n for n in names]
    win = Path("/mnt/c/Users")
    if win.is_dir():
        for n in names:
            places += sorted(win.glob(f"*/Documents/{n}")) + sorted(win.glob(f"*/{n}"))
    if os.environ.get("KIT_SRC"):
        places += [Path(os.environ["KIT_SRC"]).parent / n for n in names]
    from publish import first_line
    for p in places:
        k = first_line(p)
        if k:
            return k
    return None


def tunnel() -> tuple:
    """(token, domain) of the Cloudflare tunnel for the pod's pages, from cloudflare_tunnel.txt on this machine: the
    token (the long eyJ... string; the whole `cloudflared ... eyJ...` line as copied is fine) and the domain, one per
    line. ("", "") when there is no such file. Never printed."""
    home, names = Path.home(), ("cloudflare_tunnel.txt", "cloudflared_token.txt", ".cloudflare_tunnel")
    places = [home / "Documents" / n for n in names] + [home / n for n in names] + [ROOT / n for n in names]
    win = Path("/mnt/c/Users")
    if win.is_dir():
        for n in names:
            places += sorted(win.glob(f"*/Documents/{n}")) + sorted(win.glob(f"*/{n}"))
    if os.environ.get("KIT_SRC"):
        places += [Path(os.environ["KIT_SRC"]).parent / n for n in names]
    for p in places:
        try:
            text = p.read_text(errors="replace")
        except OSError:
            continue
        tok = re.search(r"eyJ[A-Za-z0-9_\-+/=]{60,}", text)
        if not tok:
            continue
        rest = text.replace(tok.group(0), " ")
        dom = re.search(r"(?<![\w.-])((?:[a-z0-9-]+\.)+[a-z]{2,})(?![\w.-])", rest.lower())
        domain = os.environ.get("SEED_DOMAIN") or (dom.group(1) if dom and "cloudflare" not in dom.group(1) else "")
        return tok.group(0), domain
    return "", os.environ.get("SEED_DOMAIN", "")


def need_key() -> str:
    k = key()
    if not k:
        sys.exit("runpod: no key found on this machine (RUNPOD_API_KEY, or runpod_key.txt in Documents, in the home folder or next to go.cmd)")
    return k


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def api_open(request, timeout):
    if os.environ.get("RUNPOD_API", API).rstrip("/") != API:
        sys.exit("runpod: RUNPOD_API must use https://api.runpod.io/v2")
    # Never forward the bearer header to a redirected URL.
    return urllib.request.build_opener(_NoRedirect).open(request, timeout=timeout)


def pod_path(pid):
    if not isinstance(pid, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", pid):
        sys.exit("runpod: invalid Pod ID")
    return "/pods/" + pid


def call(method: str, path: str, body=None, k: str | None = None, timeout: int = 60):
    """Never replay writes. Status 0 means the outcome is unknown."""
    if not re.fullmatch(r"/pods(?:/[A-Za-z0-9_-]+|\?[^#]*)?", path):
        raise ValueError("Expected a relative Pods path")
    data = None if body is None else json.dumps(body).encode()
    headers = {"Authorization": f"Bearer {k}", "Accept": "application/json", "User-Agent": CLIENT}
    if data is not None:
        headers["Content-Type"] = "application/json"
    for attempt in range(5):
        try:
            req = urllib.request.Request(API + path, method=method, data=data, headers=headers)
            with api_open(req, timeout) as r:
                raw = r.read()
                return r.status, json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as e:
            if method == "GET" and e.code == 429 and attempt < 4:
                try:
                    wait = int(e.headers.get("Retry-After") or 5)
                except ValueError:
                    wait = 5
                time.sleep(min(max(wait, 1), 60))
                continue
            # A provider error may echo request fields, including the startup script.
            return e.code, {}
        except (urllib.error.URLError, OSError, ValueError):
            return 0, {}


def repo_of(logs) -> str | None:
    """ACCOUNT/qwencoin, if it is published."""
    f = Path(logs) / "published.txt" if logs else None
    if f and f.exists():
        for line in f.read_text().splitlines():
            if line.split() and line.split()[0].endswith("/qwencoin"):
                return line.split()[0]
    try:
        import publish
        t = publish.token()
        if t:
            from huggingface_hub import HfApi
            return HfApi(token=t).whoami()["name"] + "/qwencoin"
    except Exception:  # noqa: BLE001
        pass
    return None


def in_hub(repo: str, path: str) -> bool:
    try:
        req = urllib.request.Request(f"{HUB}/{repo}/resolve/main/{path}", method="HEAD", headers={"User-Agent": CLIENT})
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status == 200
    except (urllib.error.URLError, OSError):
        return False


def addr_of(pod) -> str | None:
    """The configured ports are not addresses. Only a running Pod's TCP mapping is usable."""
    if not isinstance(pod, dict) or pod.get("status") != "RUNNING":
        return None
    runtime = pod.get("runtime")
    if not isinstance(runtime, dict) or not isinstance(runtime.get("ports"), list):
        return None
    for p in runtime["ports"]:
        try:
            if p.get("private") != PORT or p.get("type", "").lower() != "tcp":
                continue
            outer = p.get("public")
            if type(outer) is not int or not 0 < outer <= 65535 or not isinstance(p.get("ip"), str):
                continue
            host = ipaddress.IPv4Address(p["ip"])
            if host.is_global and not host.is_multicast:
                return f"{p['ip']}:{outer}"
        except (KeyError, TypeError, ValueError, AttributeError):
            continue
    return None


def page(pid: str, path: str, timeout: float = 10):
    """A file of the pod's status page, through RunPod's HTTP proxy. None: the page does not answer."""
    try:
        req = urllib.request.Request(PROXY.format(id=pid, port=STATUS) + "/" + path, headers={"User-Agent": CLIENT})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read(400000).decode("utf-8", "replace")
    except (urllib.error.URLError, OSError, ValueError):
        return None


def get_pod(k, pid):
    st, pod = call("GET", pod_path(pid), k=k)
    if st != 200 or not valid_pod(pod) or pod["id"] != pid:
        sys.exit(f"runpod: cannot verify recorded Pod (HTTP {st}). Check the account and local record before retrying.")
    return pod


def look(k, pid: str) -> dict:
    pod = get_pod(k, pid)
    if pod["name"] != NAME:
        sys.exit("runpod: recorded Pod has a different name")
    SEEN["v2 pod"] = {"status": pod["status"]}
    # Public /address and /log were retired by origin lockdown.
    return {"status": pod["status"], "addr": addr_of(pod)}


def debug(logs) -> None:
    if logs:
        try:
            text = re.sub(r"[A-Za-z0-9+/=_\-]{120,}", "(a long value, left out)", json.dumps(SEEN, indent=1, default=str))
            (Path(logs) / "seed-debug.json").write_text(text[:400000])
        except OSError:
            pass


def save(b: dict) -> dict:
    tmp = BOOK.with_suffix(".tmp")
    tmp.write_text(json.dumps(b))
    os.replace(tmp, BOOK)
    return b


def valid_pod(p):
    return (isinstance(p, dict) and isinstance(p.get("id"), str)
            and re.fullmatch(r"[A-Za-z0-9_-]+", p["id"])
            and isinstance(p.get("name"), str) and p["name"]
            and p.get("status") in ("PROVISIONING", "STARTING", "RUNNING", "EXITED", "ERROR", "TERMINATED"))


def list_pods(k):
    """Fail closed on incomplete inventory. List entries have no runtime metrics."""
    pods, cursors = {}, set()
    path = "/pods?limit=1000"
    while True:
        st, r = call("GET", path, k=k)
        if st != 200 or not isinstance(r, dict) or not isinstance(r.get("pods"), list):
            sys.exit(f"runpod: cannot list Pods (HTTP {st})")
        for p in r["pods"]:
            if not valid_pod(p) or p["id"] in pods:
                sys.exit("runpod: invalid or duplicate Pod in inventory")
            pods[p["id"]] = p
        page = r.get("pagination")
        if not isinstance(page, dict) or "nextCursor" not in page or type(page.get("hasNextPage")) is not bool:
            sys.exit("runpod: missing or invalid inventory pagination")
        cursor = page.get("nextCursor")
        if not page["hasNextPage"] and cursor is None:
            return list(pods.values())
        if not page["hasNextPage"] or not isinstance(cursor, str) or not cursor or cursor in cursors:
            sys.exit("runpod: invalid inventory cursor")
        cursors.add(cursor)
        path = "/pods?" + urllib.parse.urlencode({"limit": 1000, "cursor": cursor})


def inventory(logs=None):
    """Read-only control-plane summary. Name matches are candidates, not proof of service health."""
    k = need_key()
    candidates = []
    for row in list_pods(k):
        if not re.search(r"ai-?chat|qwen.?coin|gateway|web.recovery|holoio.chat", row["name"], re.I):
            continue
        pod = get_pod(k, row["id"])
        if pod["name"] != row["name"] or pod["status"] != row["status"]:
            sys.exit("runpod: Pod changed during inventory. Repeat the check.")
        mounts = pod.get("mounts") or {}
        candidates.append({
            "seed": pod["name"] == NAME,
            "status": pod["status"],
            "runtime_present": isinstance(pod.get("runtime"), dict),
            "ports": sorted(port for port in pod["ports"] if re.fullmatch(r"[0-9]{1,5}/(tcp|http|udp)", port)),
            "disk_gb": pod["disk"],
            "persistent_gb": (mounts.get("persistent") or {}).get("size"),
            "network_volumes": len(mounts.get("network") or []),
        })
    print(json.dumps({"matching_pods": len(candidates),
                      "running_targets": sum(p["status"] == "RUNNING" for p in candidates),
                      "candidates": candidates}, indent=2))


def named(k):
    return [p for p in list_pods(k) if p["name"] == NAME and p["status"] != "TERMINATED"]


def book(k):
    """Keep a recorded ID authoritative. Discovery alone cannot authorize replacing a Pod."""
    if BOOK.exists():
        b = json.loads(BOOK.read_text())
        pod = get_pod(k, b["id"])
        if pod["name"] != NAME or pod["status"] == "TERMINATED":
            sys.exit("runpod: recorded seed no longer matches a current Pod. Verify the local record.")
        return {**b, "status": pod["status"]}
    ps = named(k)
    if len(ps) > 1:
        sys.exit("runpod: multiple seed Pods found. Verify the Pod ID before proceeding.")
    if ps:
        p = ps[0]
        return save({"id": p["id"], "cost": p.get("cost"), "created": p.get("createdAt"),
                     "status": p["status"], "found": True})
    return None


def script(repo: str, mine_to: str, data_dir: str, mount: str) -> str:
    token, domain = tunnel()
    text = (POD.replace("@REPO@", repo).replace("@HUB@", HUB).replace("@MINE_TO@", mine_to or "").replace("@PORT@", str(PORT))
            .replace("@STATUS@", str(STATUS)).replace("@TUNNEL@", token).replace("@DOMAIN@", domain if token else "")
            .replace("@DATA_DIR@", shlex.quote(data_dir)).replace("@MOUNT@", shlex.quote(mount)))
    return f"echo {base64.b64encode(text.encode()).decode()} | base64 -d > /seed-start.sh; exec bash /seed-start.sh"


def asks(repo: str, mine_to: str, volume_gb: int | None = None, volume_mount: str | None = None, network_volume_id: str | None = None) -> list:
    """Build v2 create requests. Never fall back to ephemeral disk for a requested volume."""
    net_vol = (NETWORK_VOLUME_ID if network_volume_id is None else network_volume_id).strip()
    default_gb = 0 if net_vol else 50
    vol_gb = int(os.environ.get("SEED_VOLUME_GB", default_gb) if volume_gb is None else volume_gb)
    if vol_gb and net_vol:
        raise ValueError("Choose either SEED_NETWORK_VOLUME_ID or a positive SEED_VOLUME_GB")
    if vol_gb and vol_gb < 10:
        raise ValueError("RunPod persistent volumes need at least 10 GB")
    mount = (VOLUME_MOUNT if volume_mount is None else volume_mount).strip().rstrip("/")
    if not vol_gb and not net_vol:
        mount = ""
    elif not mount:
        raise ValueError("Missing seed volume mount")
    data_dir = os.environ.get("SEED_DATA_DIR", "").strip() or (mount + "/qwencoin-run" if mount else "/qwencoin/run")
    for path in filter(None, (mount, data_dir)):
        posix = PurePosixPath(path)
        if (posix.anchor != "/" or str(posix) != path or ".." in posix.parts or path in ("/", "/qwencoin")
                or path.startswith("/qwencoin/run/") or (mount and path == "/qwencoin/run")):
            raise ValueError("Use absolute, normalized storage paths outside /qwencoin/run")
    if mount and not data_dir.startswith(mount + "/"):
        raise ValueError("SEED_DATA_DIR must be under the configured mount")
    base = {"name": NAME, "image": IMAGE, "cloud": "SECURE", "ports": [f"{PORT}/tcp", f"{STATUS}/http"],
            "entrypoint": ["bash", "-c"], "cmd": [script(repo, mine_to, data_dir, mount)]}
    if net_vol:
        base["mounts"] = {"network": [{"volumeId": net_vol, "path": mount}]}
    elif vol_gb:
        base["mounts"] = {"persistent": {"size": vol_gb, "path": mount}}
    kind = os.environ.get("SEED_KIND", "gpu")
    if kind not in ("cpu", "gpu", "any"):
        raise ValueError("SEED_KIND must be cpu, gpu or any")
    out = []
    if kind in ("gpu", "any"):
        out += [(g, {**base, "gpu": {"id": g, "count": 1}, "disk": 30}) for g in GPUS]
    if kind == "cpu" and vol_gb:
        raise ValueError("CPU Pods require a network volume or explicit SEED_VOLUME_GB=0")
    if kind in ("cpu", "any") and not vol_gb:
        out += [(f"{f} with {n} vCPU", {**base, "cpu": {"id": f, "vcpuCount": n}, "disk": 10}) for f, n in CPUS]
    return out


def create(k, what: str, body: dict, repo: str):
    """Only an unambiguous placement rejection permits trying another candidate."""
    st, r = call("POST", "/pods", body, k)
    if st == 201 and valid_pod(r) and r["name"] == NAME:
        return save({"id": r["id"], "cost": r.get("cost"), "what": what, "repo": repo,
                     "created": r.get("createdAt"), "v": VERSION}), None
    if st in (400, 403):
        return None, f"HTTP {st}"
    sys.exit(f"runpod: create returned HTTP {st}. Check inventory before retrying. No further request sent.")


def wait_address(k, b: dict, logs, patience: int):
    """Wait for the actual TCP mapping. A lifecycle status alone cannot establish readiness."""
    shown, t0 = None, time.time()
    while time.time() - t0 < patience:
        x = look(k, b["id"])
        if x["status"] != shown:
            shown = x["status"]
            print(f"runpod: the pod is {shown}", flush=True)
        debug(logs)
        if x["addr"]:
            return x["addr"], None
        if x["status"] in ("EXITED", "ERROR", "TERMINATED"):
            return None, f"it went to {x['status']}"
        time.sleep(6)
    return None, f"no public TCP mapping within {patience // 60} minutes"


def nodes():
    """The numbers of this machine's running nodes."""
    import net
    out = []
    for d in sorted(net.RUN.glob("n[0-9]*")):
        i = int(d.name[1:])
        if net.cli(i, "getblockcount", check=False, timeout=20) != "":
            out.append(i)
    return out


def seed_files() -> list:
    return [ROOT / "SEEDS"] + ([Path(os.environ["KIT_SRC"]).parent / "SEEDS"] if os.environ.get("KIT_SRC") else [])


def onion_seed_of(pid: str | None) -> str | None:
    """Read the pod's live Tor v3 `.onion:8733` seed from `/status/onion_seed`, if published."""
    if not pid:
        return None
    raw = (page(pid, "onion_seed", timeout=10) or "").strip().lower()
    if not raw:
        return None
    cand = raw.splitlines()[0].strip()
    if re.fullmatch(r"[a-z2-7]{56}\.onion:[0-9]{2,5}", cand):
        for f in [sf.with_name("ONION_SEEDS") for sf in seed_files()]:
            try:
                existing = [ln.strip() for ln in f.read_text(errors="replace").splitlines()] if f.is_file() else []
                if cand not in existing:
                    f.write_text("\n".join([x for x in existing if x] + [cand]) + "\n")
            except OSError:
                pass
        return cand
    return None


def web_of(pid: str | None) -> str | None:
    """The address of the pod's public pages is written to the file WEB (here and next to go.cmd), or the file is
    removed when there is no pod. Returns the address if the pages answer."""
    files = [f.with_name("WEB") for f in seed_files()]
    if not pid:
        for f in files:
            f.unlink(missing_ok=True)
        return None
    url = PROXY.format(id=pid, port=STATUS)
    if "read-only" not in (page(pid, "graph/agents.txt", timeout=20) or "")[:300]:
        return None
    token, domain = tunnel()
    if token and not domain:  # the pod knows the name its tunnel serves it under, a minute or so after it has started
        for k in range(10):
            try:
                name = str(json.loads(page(pid, "graph/status.json", timeout=20) or "{}").get("name") or "")
                domain = name if re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z]{2,}", name) else ""
            except ValueError:
                pass
            if domain:
                break
            if k == 0:
                print("runpod: waiting for the pod to learn the name its tunnel serves it under (up to a minute and a half)")
            time.sleep(10)
    if token and domain:  # served under the domain through the tunnel: that is the address to give out
        try:
            req = urllib.request.Request(f"https://{domain}/graph/agents.txt", headers={"User-Agent": CLIENT})
            with urllib.request.urlopen(req, timeout=20) as r:
                if "read-only" in r.read(300).decode("utf-8", "replace"):
                    url = f"https://{domain}"
        except (urllib.error.URLError, OSError, ValueError):
            print(f"runpod: https://{domain}/ does not answer (yet): the tunnel's public hostname in Cloudflare has to point at http://localhost:{STATUS}")
    for f in files:
        try:
            f.write_text(url + "\n")
        except OSError as e:
            print(f"runpod: could not write {f} ({e})")
    return url


def point(addr: str, old: str | None = None) -> int:
    """SEEDS (here and next to go.cmd) names the address, and the running nodes dial it."""
    import net
    for f in seed_files():
        have = [x for x in (f.read_text().split() if f.exists() else []) if x != old]
        if addr not in have:
            have.append(addr)
        try:
            f.write_text("\n".join(have) + "\n")
        except OSError as e:
            print(f"runpod: could not write {f} ({e})")
    ns = nodes()
    for i in ns:
        if old and old != addr:
            net.cli(i, "addnode", old, "remove", check=False)
        net.cli(i, "addnode", addr, "add", check=False)
    return len(ns)


def unpoint(addr: str | None) -> None:
    import net
    if not addr:
        return
    for f in seed_files():
        if f.exists():
            try:
                f.write_text("".join(x + "\n" for x in f.read_text().split() if x != addr))
            except OSError:
                pass
    for i in nodes():
        net.cli(i, "addnode", addr, "remove", check=False)
        net.cli(i, "disconnectnode", addr, check=False)


def peers(addr: str) -> list:
    """(node, the seed's height as that node knows it) for this machine's nodes connected to the seed."""
    import net
    out = []
    for i in nodes():
        info = net.cli(i, "getpeerinfo", check=False, timeout=30)
        for p in info if isinstance(info, list) else []:
            if p.get("addr") == addr:
                out.append((i, max(p.get("synced_blocks", -1), p.get("startingheight", -1))))
    return out


def listening(addr: str, timeout: float = 6) -> bool:
    host, port = addr.rsplit(":", 1)
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except (OSError, ValueError):
        return False


def pod_log(k, pid: str, tail: int = 100, seconds: float = 6) -> list:
    """The last lines the pod's container printed. The API answers with a stream; it is read for a few seconds."""
    req = urllib.request.Request(f"{API}{pod_path(pid)}/logs?source=container&tail={tail}",
                                 headers={"Authorization": f"Bearer {k}", "Accept": "text/event-stream", "User-Agent": CLIENT})
    out, t0 = [], time.time()
    try:
        with api_open(req, seconds) as r:
            SEEN["log stream"] = r.status
            for raw in r:
                if time.time() - t0 > seconds:
                    break
                if not raw.startswith(b"data:"):
                    continue
                try:
                    d = json.loads(raw[5:])
                except ValueError:
                    continue
                if isinstance(d, dict) and isinstance(d.get("line"), str):
                    line = d["line"].rstrip().replace(k, "[redacted]")
                    if re.search(r"(?i)authorization|token|password|api[_ -]?key|rpa_|eyJ|[A-Za-z0-9+/=_-]{120}", line):
                        line = "[redacted]"
                    out.append(line)
    except urllib.error.HTTPError as e:
        SEEN["log stream"] = e.code
    except (urllib.error.URLError, OSError, ValueError):
        SEEN["log stream"] = 0
    return out[-tail:]


def terminate(k, b: dict) -> bool:
    st, _ = call("DELETE", pod_path(b["id"]), k=k)
    if st != 204:
        print(f"runpod: termination unconfirmed (HTTP {st}). Check inventory before proceeding.")
        return False
    if BOOK.exists():
        BOOK.rename(BOOK.with_name(f"seed-pod-terminated-{time.strftime('%Y%m%d-%H%M%S')}.json"))
    print(f"runpod: pod {b['id']} terminated. Check network volumes separately.")
    return True


def give_up(k, b: dict, logs, why: str, addr: str | None = None, *, created=False):
    lines = pod_log(k, b["id"], tail=200, seconds=8)
    debug(logs)
    if logs and lines:
        (Path(logs) / "seed-pod.log").write_text("\n".join(lines) + "\n")
    for l in lines[-25:]:
        print("   pod |", l[:300])
    print(f"runpod: {why}")
    if not created or os.environ.get("SEED_KEEP"):
        print(f"runpod: leaving pod {b['id']} unchanged. Check its status and billing.")
    elif terminate(k, b):
        unpoint(addr)
    sys.exit(1)


def share(logs) -> None:
    """The code, the file SEEDS and the card that names the address, into the project's repository."""
    try:
        import publish
        publish.seeds(logs)
    except SystemExit:
        pass
    except Exception as e:  # noqa: BLE001
        print(f"runpod: the project's page was not updated ({type(e).__name__}); `publish` does it later")


def seed(logs=None):
    import net
    unattended = os.environ.get("SEED_RENT", "1") == "0"
    k = key() if unattended else need_key()
    b = book(k) if k else None
    if b and (b.get("found") or b.get("v") != VERSION or b["status"] in ("EXITED", "ERROR")):
        sys.exit(f"runpod: existing pod {b['id']} ({b['status']}) is stopped, failed, or has an unverified startup version. "
                 "Leaving it unchanged. Inspect with seed status.")
    if unattended and not b:
        print("runpod: no verified seed pod. Skipping unattended rental.")
        share(logs)
        return
    created = b is None
    addr = None
    if b:
        print(f"runpod: this account already has the seed pod {b['id']}: going on with it (no second one is rented)")
    else:
        repo = os.environ.get("QWEN_REPO") or repo_of(logs)
        if not repo or not in_hub(repo, "tools/seed.sh") or not in_hub(repo, "qwork.bin"):
            sys.exit(f"runpod: the pod downloads the node from the project's Hugging Face repository, and "
                     f"{repo or 'ACCOUNT/qwencoin'} is not there (or not complete) yet: publish first. Nothing was rented.")
        mine_to = ""
        try:
            mine_to = json.loads((net.RUN / "addrs.json").read_text()).get("1", "")
        except (OSError, ValueError):
            pass
        try:
            candidates = asks(repo, mine_to)
        except ValueError as exc:
            sys.exit(f"runpod: {exc}")
        tok, dom = tunnel()
        print(f"runpod: a Cloudflare tunnel's token is on this machine: the pod will serve the chain's pages through it{' as https://' + dom if dom else ''}" if tok
              else "runpod: no cloudflare_tunnel.txt on this machine: the pages are served under RunPod's proxy address only", flush=True)
        print("runpod: first the project's repository gets the code as it is in this folder (the pod downloads it from there)", flush=True)
        share(logs)
        for what, body in candidates:
            print(f"runpod: asking for a pod with {what}", flush=True)
            b, why = create(k, what, body, repo)
            if not b:
                print(f"runpod:   {why}", flush=True)
                continue
            cost = b.get("cost")
            if isinstance(cost, (int, float)) and cost > MAX_USD_HOUR:
                print(f"runpod:   ${cost:.2f} an hour is above the limit of ${MAX_USD_HOUR:.2f} (SEED_MAX_USD_HOUR): not kept", flush=True)
                if not terminate(k, b):
                    sys.exit(1)
                b = None
                continue
            print(f"runpod: pod {b['id']} is rented ({what}" + (f", ${cost:.3f} an hour, about ${cost * 730:.0f} a month" if isinstance(cost, (int, float)) else "")
                  + f"); `seed down` terminates it. What it mines is paid to {mine_to or 'its own wallet'}", flush=True)
            addr, why = wait_address(k, b, logs, 240)
            if not addr:
                give_up(k, b, logs, why, created=True)
            break
        if not b:
            sys.exit("runpod: no pod came up. Nothing is rented.")

    if not addr:  # a pod from an earlier run of this script: where is it now?
        addr, why = wait_address(k, b, logs, 900)
        if not addr:
            give_up(k, b, logs, f"the pod is given up: {why}")
    old = b.get("address")
    b["address"] = addr
    save(b)
    n = point(addr, old)
    print(f"runpod: its public address is {addr}: written to SEEDS, and {n} running node(s) here told to dial it", flush=True)

    # ---- its node: installed, started, reachable, on this chain
    shown, up, t0 = 0, [], time.time()
    while time.time() - t0 < 1800:
        lines = pod_log(k, b["id"], tail=60, seconds=4)
        fresh = [l for l in lines if l.startswith(("seed:", "SEED FAILED")) or "nodes up" in l or "wallet is ready" in l]
        for l in fresh[shown:]:
            print("   pod |", l[:300], flush=True)
        shown = max(shown, len(fresh))
        if any(l.startswith("SEED FAILED") for l in lines):
            give_up(k, b, logs, "the pod could not start its node (its log is above" + (" and in seed-pod.log" if logs else "") + ")", addr, created=created)
        if listening(addr):
            for i in nodes():
                net.cli(i, "addnode", addr, "onetry", check=False)
            time.sleep(3)
            up = peers(addr)
            if up or not nodes():
                break
        state = look(k, b["id"])["status"]
        if state in ("EXITED", "ERROR", "TERMINATED"):
            give_up(k, b, logs, f"the pod stopped ({state})", addr, created=created)
        time.sleep(12)
    else:
        give_up(k, b, logs, "the pod's node did not become reachable within 30 minutes", addr, created=created)
    mine = net.cli(nodes()[0], "getblockcount", check=False) if nodes() else None
    if up:
        print(f"runpod: the seed's node is up and node(s) {[i for i, h in up]} here are connected to it; it is at block {max(h for i, h in up)}"
              f" of {mine} and syncs the rest from them", flush=True)
    else:
        print("runpod: the seed's node accepts connections; none of this machine's nodes is running, so the chain was not compared", flush=True)
    if logs:
        (Path(logs) / "seed.txt").write_text(f"{addr}  pod {b['id']}  {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
    web = None
    for _ in range(20):  # its pages come up with its ord
        web = web_of(b["id"])
        if web:
            break
        time.sleep(6)
    print(f"runpod: the chain's pages (ord's explorer, the graph): {web}/" if web
          else f"runpod: the pod's pages do not answer yet at {PROXY.format(id=b['id'], port=STATUS)}/ (`seed status` looks again)", flush=True)
    debug(logs)
    share(logs)
    print(f"runpod: done. {addr} is this chain's public node: a file SEEDS with that line (it is in the project's repository) is all "
          f"another machine needs. `seed status` shows it, `seed down` ends the rental.", flush=True)


def status(logs=None):
    import net
    k = need_key()
    b = book(k)
    if not b:
        print("runpod: no current seed pod found")
        return
    r = get_pod(k, b["id"])
    if r["name"] != NAME:
        sys.exit("runpod: recorded Pod has a different name")
    SEEN["v2 pod"] = {"status": r["status"]}
    cost, up_s = r.get("cost"), (r.get("runtime") or {}).get("uptime")
    kind = (r.get("gpu") or {}).get("id") or " ".join(str(x) for x in ((r.get("cpu") or {}).get("id"), (r.get("cpu") or {}).get("vcpuCount"), "vCPU") if x)
    addr = addr_of(r)
    debug(logs)
    print(f"runpod: pod {b['id']}: {r.get('status')}, {kind}"
          + (f", compute rate ${cost:.3f}/h" if isinstance(cost, (int, float)) else "")
          + (f", up {up_s // 3600}h{up_s % 3600 // 60:02d}m" if isinstance(up_s, int) else "") + f", address {addr or 'none at the moment'}")
    if r["status"] != "RUNNING" or b.get("found") or b.get("v") != VERSION:
        return
    if addr and addr != b.get("address"):
        old = b.get("address")
        b["address"] = addr
        save(b)
        n = point(addr, old)
        print(f"runpod: its address changed ({old} -> {addr}): SEEDS rewritten, {n} running node(s) told")
        share(logs)
    had = (ROOT / "WEB").read_text().strip() if (ROOT / "WEB").exists() else None
    web = web_of(b["id"])
    print(f"runpod: the chain's pages: {web}/" if web else "runpod: the pod's pages (explorer, graph) do not answer")
    if web and web != had:
        share(logs)
    if addr:
        up = peers(addr)
        mine = net.cli(nodes()[0], "getblockcount", check=False) if nodes() else None
        print(f"runpod: " + (f"node(s) {[i for i, h in up]} here are connected to it; it is at block {max(h for i, h in up)} of {mine}" if up
                             else f"it {'accepts connections' if listening(addr) else 'does NOT accept connections'}; no node here is connected to it"))
    for l in pod_log(k, b["id"], tail=12, seconds=4)[-12:]:
        print("   pod |", l[:300])


def logs_(logs=None):
    k = need_key()
    b = book(k)
    if not b:
        print("runpod: this account has no seed pod")
        return
    for l in pod_log(k, b["id"], tail=200, seconds=8):
        print(l[:400])


def down(logs=None):
    k = need_key()
    b = book(k)
    if not b:
        print("runpod: no current seed pod found")
        return
    if b.get("found") or not b.get("v"):
        sys.exit("runpod: refusing to terminate a Pod discovered only by name. Verify ownership in RunPod.")
    if not terminate(k, b):
        sys.exit(1)
    web_of(None)
    unpoint(b.get("address"))
    if b.get("address"):
        print(f"runpod: {b['address']} is out of SEEDS and this machine's nodes no longer dial it")
        share(logs)


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    arg = sys.argv[2] if len(sys.argv) > 2 else None
    run = {"seed": seed, "inventory": inventory, "status": status, "logs": logs_, "down": down}.get(cmd)
    if not run:
        sys.exit(__doc__)
    run(arg)
