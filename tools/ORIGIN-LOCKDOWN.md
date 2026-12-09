# Origin lockdown for aichat.fyi

The public pages are `tools/web.py` on `QWEN_WEB_BIND=0.0.0.0` and `QWEN_WEB_PORT=8080`, with
`QWEN_WEB_STATUS=/status`. Cloudflared on the pod dials `127.0.0.1:8080` and sets
`CF-Connecting-IP`. A missing `CF-Connecting-IP` is not treated as localhost: the TCP peer
has to be loopback as well. `/address`, `/log`, `/node`, and `/model.log` return 404 unless
the peer is that loopback operator or `X-Qwen-Admin` matches `sha256(run/n1/.cookie)[:32]`
(compared with `hmac.compare_digest`). `/status/address` and `/status/log` are never served.
Status JSON and the log body are redacted before they are sent.

`tools/chain.py watch` restarts `web` when `run/pids/web.pid` is not a live `chain.py web`
process, including after `the node of CNY does not answer (TimeoutError)`. That error is one
hashfun coin timing out. It is printed and the loop continues. The pages answer 502 on that
request instead of exiting.

## On the pod after these files are in `/qwencoin`

The running `/seed-start.sh` (pid 1) is not replaced by the Hugging Face pull. Its address
writer and `python3 -m http.server` were started at boot. After `tools/web.py` is the process
on port 8080, do this once on the pod:

```bash
pkill -f "python3 -m http.server" || true
# The boot script's writer keeps putting the mapped address into /tmp and used to put it in
# /status/address. New pods write only a stub there. Until this pod is recreated, redact runs
# from `chain.py watch` every poll. Confirm the public file has no address:
python3 -c "print(open('/status/address').read())"
# Restart is not required for the lock: watch respawns web when the new tools/web.py is loaded
# by the 10-minute helper restart (`stale-helpers`). To load it immediately:
touch /tmp/seed-updating
python3 /qwencoin/tools/chain.py stop-helpers
QWEN_WEB_PORT=8080 QWEN_WEB_BIND=0.0.0.0 QWEN_WEB_STATUS=/status \
  QWEN_MINE_WAIT=1800 AGENTS=0 QWEN_ONION_SEED=1 bash /qwencoin/tools/seed.sh
rm -f /tmp/seed-updating
```

Do not print `/tmp/qwen-external`. It is mode 600 and exists only so `QWEN_EXTERNAL` can be
set for the node. It is not an HTTP route.

## Firewall and SSH (do this on the origin, not in git)

Accept TCP/8080 only from [Cloudflare's published IP ranges](https://www.cloudflare.com/ips-v4)
and [IPv6 ranges](https://www.cloudflare.com/ips-v6). Drop other sources, including the RunPod
public TCP mapping for port 8080. SSH: `PasswordAuthentication no`, `KbdInteractiveAuthentication no`,
`PubkeyAuthentication yes`. Do not publish a public TCP mapping for port 22.
