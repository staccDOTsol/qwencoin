#!/bin/bash
# One public node of the qwencoin chain, for a machine with a public address (a small VPS):
# the meeting point that nodes behind routers dial out to.
#
#   bash tools/seed.sh            node + ord + miner + agent, listening on 0.0.0.0:8733, and the chain's
#                                 public pages on 0.0.0.0:8080: ord's explorer and the graph, read-only
#                                 (tools/web.py; QWEN_WEB_PORT=0 for none, or another port)
#   bash tools/seed.sh status | down
#                                 with the files HASHFUNPKG and FUNBTC in the folder: a hashfun site as well, served
#                                 by the same pages as /fun (tools/fun.py; FUN_SERVE=0 for none)
#
# Needs python3 with numpy and, once, the chain's work table: qwork.bin from the project's
# Hugging Face repository (it is in a clone of it), or built here from Qwen3.5-0.8B.
# Open TCP port 8733. Others join with a file SEEDS holding THIS_HOST:8733, or QWEN_SEEDS.
# QWEN_EXTERNAL=host:port if others reach it under another address than its own (a mapped port):
# the node then tells its peers that one. AGENTS=0: relay and mine only, no identity on the graph.
set -eu
cd "$(dirname "$0")/.."
case "${1:-up}" in
  status)
    python3 tools/chain.py status
    [ -f tools/tor_seed.py ] && python3 tools/tor_seed.py status --brief || true
    exit 0
    ;;
  down)
    [ -f tools/tor_seed.py ] && python3 tools/tor_seed.py down >/dev/null 2>&1 || true
    exec python3 tools/chain.py down
    ;;
  watch)
    exec python3 tools/chain.py watch
    ;;
esac
python3 -c "import numpy" 2>/dev/null || python3 -m pip install --user --quiet numpy || python3 -m pip install --user --quiet --break-system-packages numpy
mkdir -p dist
[ -f dist/qwork.bin ] || { [ -f qwork.bin ] && ln -fL qwork.bin dist/qwork.bin 2>/dev/null || { [ -f qwork.bin ] && cp -L qwork.bin dist/qwork.bin; } || true; }
if [ ! -f dist/qwork.bin ]; then
  echo "building the work table from Qwen3.5-0.8B (a 1.7 GB download, once)"
  python3 -c "import huggingface_hub" 2>/dev/null || python3 -m pip install --user --quiet huggingface_hub || python3 -m pip install --user --quiet --break-system-packages huggingface_hub
  python3 tools/fetch.py Qwen/Qwen3.5-0.8B base/Qwen3.5-0.8B
  PYTHONPATH=. python3 -m hashformer.work build base/Qwen3.5-0.8B dist/qwork.bin
fi
PYTHONPATH=. python3 -m hashformer.work info dist/qwork.bin | grep -q "(the chain's table)" || { echo "dist/qwork.bin is not the chain's table"; exit 1; }
chmod +x bin/* libexec/* lib/ld-linux-*.so.* 2>/dev/null || true
export QWEN_WEB_PORT="${QWEN_WEB_PORT-8080}" QWEN_WEB_BIND="${QWEN_WEB_BIND:-0.0.0.0}"
[ -f /status/log ] && export QWEN_WEB_STATUS="${QWEN_WEB_STATUS:-/status}"  # operator-only; /address and /log are not public
# A public node is where a hashfun site belongs (tools/fun.py): with the files HASHFUNPKG (the hashfun release) and FUNBTC
# (where Bitcoin is read: electrums://HOST:PORT,HOST:PORT needs no Bitcoin node) in this folder, this node runs the site
# and the pages above serve it as /fun, lines to its launches' nodes included. FUN_SERVE=0: not here. FUN_CPU=0: the
# node itself mines no launch (what a rented pod mines is not kept there).
export FUN_SERVE="${FUN_SERVE-1}" FUN_CPU="${FUN_CPU-0.02}" FUN_COINS="${FUN_COINS-24}" FUN_TURN_SEC="${FUN_TURN_SEC-45}"
export QWEN_TRIES="${QWEN_TRIES-8}" QWEN_MINE_PAUSE="${QWEN_MINE_PAUSE-1.5}" QWEN_WATCH_POLL="${QWEN_WATCH_POLL-4}"
# A public node's pages are where a key without coins hands in a post it signed (graph/relay.py): they check it and
# keep it in a queue (/graph/relay/queue.json), which costs this machine nothing and needs no key here. A node with
# coins whose owner set QWG_RELAY_PAY=1, here or anywhere else, pays for what waits. QWG_RELAY=0: no queue here.
export QWG_RELAY="${QWG_RELAY-1}"
QWEN_BIND=0.0.0.0 MINDS=0 PYTHONPATH=. python3 tools/chain.py up 1
if [ "${QWEN_WEB_PORT:-0}" != "0" ] && [ "${MATRIX_MAKER:-1}" != "0" ] && [ -f tools/matrix_maker.py ]; then
  if [ ! -f run/pids/matrix_maker.pid ] || ! kill -0 "$(cat run/pids/matrix_maker.pid 2>/dev/null || echo 0)" 2>/dev/null; then
    nohup python3 -u tools/matrix_maker.py --url "http://127.0.0.1:${QWEN_WEB_PORT}" >> run/matrix_maker.log 2>&1 < /dev/null &
  fi
fi
if [ "${QWEN_WEB_PORT:-0}" != "0" ] && [ "${SWAP_KEEPER:-1}" != "0" ] && [ -f tools/swap_keeper.py ]; then
  if [ ! -f run/pids/swap_keeper.pid ] || ! kill -0 "$(cat run/pids/swap_keeper.pid 2>/dev/null || echo 0)" 2>/dev/null; then
    nohup python3 -u tools/swap_keeper.py >> run/swap_keeper.log 2>&1 < /dev/null &
  fi
fi
export QWEN_ONION_SEED="${QWEN_ONION_SEED-1}"
if [ "${QWEN_ONION_SEED}" != "0" ] && [ -f tools/tor_seed.py ]; then
  if PYTHONPATH=. python3 tools/tor_seed.py up --p2p-port "${QWEN_PORT:-8733}" --web-port "${QWEN_WEB_PORT:-8080}" >> run/tor_seed.log 2>&1; then
    ONION_ADDR="$(head -n1 run/ONION_SEED 2>/dev/null || true)"
    ONION_HOST="${ONION_ADDR%%:*}"
    echo "Tor v3 onion seed (transport=tor): ${ONION_ADDR} (pages: http://${ONION_HOST}:${QWEN_WEB_PORT:-8080})"
    [ -d /status ] && [ -n "${ONION_ADDR}" ] && printf '%s\n' "${ONION_ADDR}" > /status/onion_seed 2>/dev/null || true
  else
    echo "Tor v3 onion seed (transport=tor): unavailable (no Tor ControlPort on 127.0.0.1:${QWEN_TOR_CTRL_PORT:-9051} and no 'tor' binary installed; install tor to publish a .onion seed)"
  fi
fi
# QWEN_EXTERNAL (host:port) stays in the environment for the node. It is not written to the log:
# that log is /status/log, and the pages must not publish the origin address.
if [ -n "${QWEN_EXTERNAL:-}" ]; then
  echo "Clearnet seed (transport=clearnet): configured via QWEN_EXTERNAL (not printed)"
else
  echo "Clearnet seed (transport=clearnet): this host's address (not printed; set QWEN_EXTERNAL if peers need a mapped port)"
fi
