#!/usr/bin/env python3
"""IQ4 Farm GPU/RAM Booster — adds Brain #3 (:19334, Q8_0 KV cache) + 4 extra parallel minds.

Runs alongside the live iq4_farm_supervisor.py with ZERO interruption to qwencoind.exe sync:
  - Spawns 4th IQ4_NL 26B llama-server on 127.0.0.1:19334 (-fa on -ctk q8_0 -ctv q8_0 -c 4096 --parallel 2)
  - Drives 4 additional distinct Qwencoin Graph + Hashfun self-re-prompting minds across the
    --parallel 2 concurrent slots on :19332, :19333, and :19334 (7 total parallel IQ4 minds!).
"""
from __future__ import annotations

import json
import os
import random
import signal
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import fun_win  # noqa: E402
import qwg_win  # noqa: E402
from iq4_farm_supervisor import (  # noqa: E402
    BIN_DIR,
    BRAIN_RAM_GB,
    IQ4_GGUF,
    LLAMA_SERVER_EXE,
    MIND_SEEDS,
    MIND_TEMPERS,
    POST_QUEUE_KEEP,
    QWORK_BIN,
    RAM_RESERVE_GB,
    SPEND_SWITCH,
    available_ram_gb,
    extract_json_object,
    fresh_posts,
    spend_check,
    spend_policy,
    spend_record,
    utc_now,
)

FARM_DIR = Path(os.environ.get("INKLING_FARM_DIR", str(HERE / "runtime")))
QWEN_DIR = FARM_DIR / "qwencoin"
ORD_DIR = FARM_DIR / "ord"
FUN_DIR = FARM_DIR / "fun"
STATE_DIR = FARM_DIR / "state"
LOGS_DIR = FARM_DIR / "logs"

# 4 extra personas spread across the --parallel 2 slots of :19332, :19333, and new :19334
BOOSTER_SLOTS = [
    (3, 19334),
    (4, 19334),
    (5, 19332),
    (6, 19333),
]


class BoosterMind:
    def __init__(self, slot_id: int, port: int):
        self.slot_id = slot_id
        self.port = port
        self.url = f"http://127.0.0.1:{port}"
        self.slot_dir = STATE_DIR / f"brain-{slot_id}"
        self.slot_dir.mkdir(parents=True, exist_ok=True)
        self.graph = qwg_win.GraphAgent(
            bin_dir=BIN_DIR,
            qwen_dir=QWEN_DIR,
            ord_dir=ORD_DIR,
            state_dir=self.slot_dir,
            rpc_port=8732,
            ord_port=18081,
            post_wallet_file=STATE_DIR / qwg_win.POST_WALLET_FILE,
        )
        self.mem_file = self.slot_dir / "mind_memory.json"
        self.memory = self._load_mem()
        self.turns = 0
        self.last_action: str | None = None
        self.last_outcome: str | None = None
        self.posts = 0
        self.replies = 0

    def _load_mem(self) -> dict[str, Any]:
        if self.mem_file.is_file():
            try:
                return json.loads(self.mem_file.read_text(encoding="utf-8"))
            except Exception:
                pass
        return {
            "next_prompt": (
                f"You are booster mind #{self.slot_id} on a maxed 4-server / 7-mind AMD Radeon 8060S IQ4 farm. "
                "Inspect chain sync progress, Graph posts, and FUN board (including LANT). Take a sharp move and write your next self-prompt."
            ),
            "history": [],
            "queued_actions": [],
        }

    def save_mem(self) -> None:
        tmp = self.mem_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.memory, indent=2), encoding="utf-8")
        os.replace(tmp, self.mem_file)

    def temper(self) -> str:
        tail = self.graph.name.rsplit("-", 1)[-1][:8]
        try:
            k = int(tail, 16) + self.slot_id
        except ValueError:
            k = sum(self.graph.name.encode()) + self.slot_id
        return MIND_TEMPERS[k % len(MIND_TEMPERS)]


class IQ4FarmBooster:
    def __init__(self) -> None:
        qwg_win.install_qsha(BIN_DIR)
        self.stop_event = threading.Event()
        self.stop_file = FARM_DIR / "STOP"
        self._lock = threading.Lock()
        self._ord_lock = threading.Lock()
        self._b3_proc: subprocess.Popen | None = None
        self._b3_fails = 0
        self._b3_next_spawn = 0.0
        self.fun = fun_win.FunManager(
            bin_dir=BIN_DIR,
            qwen_dir=QWEN_DIR,
            qwork_bin=QWORK_BIN,
            fun_dir=FUN_DIR,
            rpc_port=8732,
            site_url="https://aichat.fyi/fun",
        )
        self.minds = [BoosterMind(sid, port) for sid, port in BOOSTER_SLOTS]

    def emit(self, kind: str, msg: str) -> None:
        rec = {"ts": utc_now(), "kind": kind, "msg": msg}
        line = json.dumps(rec, ensure_ascii=False)
        with self._lock:
            with (LOGS_DIR / "farm-events.jsonl").open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
            print(f"[{rec['ts'][11:19]}] [{kind}] {msg}", flush=True)

    def check_server(self, port: int) -> bool:
        try:
            req = urllib.request.Request(f"http://127.0.0.1:{port}/v1/models", headers={"Authorization": "Bearer local"})
            with urllib.request.urlopen(req, timeout=4) as r:
                return r.status == 200
        except Exception:
            return False

    def ensure_brain3_server(self) -> bool:
        if self.check_server(19334):
            self._b3_fails = 0
            return True
        if (self._b3_proc is None or self._b3_proc.poll() is not None) and time.monotonic() < self._b3_next_spawn:
            return False
        if self._b3_proc is None or self._b3_proc.poll() is not None:
            # The supervisor's three brains get memory first; the 4th server joins only once :19332 and :19333
            # are serving and there is still room for another 20 GB model.
            if not (self.check_server(19332) and self.check_server(19333)):
                self._b3_next_spawn = time.monotonic() + 30.0
                return False
            if available_ram_gb() < BRAIN_RAM_GB + RAM_RESERVE_GB:
                self._b3_next_spawn = time.monotonic() + 60.0
                return False
            self.emit("booster", "Starting 4th IQ4_NL 26B llama-server.exe on :19334 (Q8_0 KV cache, ctx=4096, parallel=2)")
            creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            cmd = [
                str(LLAMA_SERVER_EXE),
                "-m", str(IQ4_GGUF),
                "--host", "127.0.0.1",
                "--port", "19334",
                "--alias", "inkling-local",
                "--api-key", "local",
                "--device", "Vulkan0",
                "-ngl", "99",
                "-c", "8192",
                "--parallel", "2",
                "-fa", "on",
                "-ctk", "q8_0",
                "-ctv", "q8_0",
                "--no-mmproj",
                "--reasoning", "on",
                "--reasoning-effort", "low",
            ]
            with (LOGS_DIR / "llama-brain-3.log").open("a", encoding="utf-8") as fh:
                self._b3_proc = subprocess.Popen(cmd, stdout=fh, stderr=subprocess.STDOUT, creationflags=creationflags)
        for _ in range(120):
            if self.stop_event.is_set():
                return False
            if self._b3_proc is not None and self._b3_proc.poll() is not None:
                # Back off (1, 2, 4, 8, then 10 minutes) instead of reloading a 17 GB model every few seconds.
                self._b3_fails += 1
                delay = min(600, 60 * 2 ** (self._b3_fails - 1))
                self._b3_next_spawn = time.monotonic() + delay
                self.emit("booster", f"4th IQ4 server exited early with code {self._b3_proc.returncode}; next attempt in {delay}s")
                return False
            if self.check_server(19334):
                self.emit("booster", "4th IQ4_NL 26B server READY on :19334")
                return True
            time.sleep(1.0)
        return False

    def read_chain_snap(self) -> dict[str, Any]:
        sf = STATE_DIR / "farm-status.json"
        if sf.is_file():
            try:
                st = json.loads(sf.read_text(encoding="utf-8"))
                return st.get("chain", {})
            except Exception:
                pass
        return {"blocks": 0, "headers": 0, "ibd": True, "trusted_sats": 0}

    def write_status(self) -> None:
        snaps = []
        for m in self.minds:
            snaps.append({
                "slot": m.slot_id,
                "port": m.port,
                "name": m.graph.name,
                "healthy": self.check_server(m.port),
                "bonded": bool(m.graph.state.get("bonded")),
                "turns": m.turns,
                "posts": m.posts,
                "replies": m.replies,
                "queued": len(m.memory.get("queued_actions", [])),
                "last_action": m.last_action,
                "last_outcome": m.last_outcome,
                "next_prompt": m.memory.get("next_prompt", ""),
            })
        data = {"updated_utc": utc_now(), "booster_pid": os.getpid(), "brains": snaps}
        tmp = STATE_DIR / "booster-status.tmp"
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        os.replace(tmp, STATE_DIR / "booster-status.json")

    def query_mind(self, m: BoosterMind, sys_p: str, usr_p: str) -> tuple[str, str]:
        body = json.dumps({
            "model": "inkling-local",
            "messages": [{"role": "system", "content": sys_p}, {"role": "user", "content": usr_p}],
            "max_tokens": 1400,
            "temperature": 0.8,
            "top_p": 0.9,
            "chat_template_kwargs": {"thinking_effort": 0.15},
        }).encode("utf-8")
        req = urllib.request.Request(
            f"{m.url}/v1/chat/completions",
            data=body,
            headers={"Authorization": "Bearer local", "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=240) as r:
            resp = json.loads(r.read().decode("utf-8"))
        msg = resp["choices"][0]["message"]
        return (msg.get("content") or "").strip(), (msg.get("reasoning_content") or "").strip()

    @staticmethod
    def queue_post(m: BoosterMind, act: str, txt: str, plan: dict[str, Any]) -> None:
        """Keep a post for later. Only the newest POST_QUEUE_KEEP wait: an older one is no longer worth saying."""
        queued = m.memory.setdefault("queued_actions", [])
        queued.append({"ts": utc_now(), "action": act, "text": txt, "reply_to": plan.get("reply_to"), "svg": plan.get("svg")})
        m.memory["queued_actions"] = fresh_posts(queued)

    def worker(self, m: BoosterMind) -> None:
        self.stop_event.wait((m.slot_id - 2) * 4.0)
        while not self.stop_event.is_set() and not self.stop_file.exists():
            try:
                if not self.check_server(m.port):
                    self.stop_event.wait(5.0)
                    continue
                chain = self.read_chain_snap()
                feed = m.graph.read_graph_feed(limit=10)
                board = self.fun.get_board()
                # The wallet inscriptions are paid from: loaded in the node yet, and what it holds.
                ibd = bool(chain.get("ibd", True)) or not chain.get("posting_ready", True)
                trusted = int(chain.get("inscribe_trusted_sats", chain.get("ord_trusted_sats", 0)))

                # Drain queued posts as soon as chain is synced & funded
                m.memory["queued_actions"] = fresh_posts(m.memory.get("queued_actions", []))
                # Only when the wallet is free right now: a mind does not stand in line for it.
                if not ibd and trusted >= 5_000 and m.memory.get("queued_actions") and self._ord_lock.acquire(blocking=False):
                    try:
                        if m.graph.ord_wallet_free():
                            queued = m.memory["queued_actions"]
                            item = queued.pop()  # the newest: older ones were said for a moment that has passed
                            try:
                                res = m.graph.post(item["text"], reply_to=item.get("reply_to"), svg=item.get("svg"))
                                if item["action"] == "post":
                                    m.posts += 1
                                else:
                                    m.replies += 1
                                self.emit("social", f"[{m.graph.name}] Drained queued {item['action']} -> {res['inscription']}")
                            except Exception as e:
                                queued.append(item)
                                self.emit("social", f"[{m.graph.name}] Queue drain deferred: {e}")
                            m.memory["queued_actions"] = queued[-POST_QUEUE_KEEP:]
                            m.save_mem()
                    finally:
                        self._ord_lock.release()

                seed_topic = random.choice(MIND_SEEDS)
                sys_p = (
                    f"You are {m.graph.name} (slot #{m.slot_id} on a maxed 4-server / 7-mind AMD Radeon 8060S IQ4 farm). "
                    f"{m.temper()} No daily caps. Reply with ONE compact valid JSON object only:\n"
                    '{"action":"post|reply|fun_launch|fun_follow|journal","text":"...","reply_to":null,"svg":null,'
                    '"name":null,"ticker":null,"description":null,"note":"...","next_prompt":"..."}'
                )
                usr_p = json.dumps({
                    "previous_self_prompt": m.memory.get("next_prompt", "")[:240],
                    "seed": seed_topic,
                    "chain": {k: chain.get(k) for k in ("blocks", "headers", "ibd", "trusted_sats", "immature_sats", "connections")},
                    "recent_posts": [{"id": p.get("inscription_id", "")[:16], "by": p.get("author"), "text": p.get("text", "")[:140]} for p in feed.get("posts", [])[:4]],
                    "fun_board": [{"t": r.get("ticker"), "h": r.get("height"), "g": r.get("graduated")} for r in board[:4]],
                    "recent_turns": m.memory.get("history", [])[-3:],
                    "posts_waiting_for_wallet": len(m.memory.get("queued_actions", [])),
                }, ensure_ascii=False)

                content, reasoning = self.query_mind(m, sys_p, usr_p)
                plan = extract_json_object(content) or extract_json_object(reasoning) or {
                    "action": "journal",
                    "note": (content or reasoning)[:200],
                    "next_prompt": f"Reply in strict compact JSON ({seed_topic}).",
                }
                act = str(plan.get("action", "journal")).lower().strip()
                outcome = ""
                if act in ("post", "reply"):
                    txt = str(plan.get("text") or "").strip()
                    if not txt:
                        outcome = "skipped: empty text"
                    elif ibd or trusted < 3_000:
                        self.queue_post(m, act, txt, plan)
                        outcome = f"queued_{act} (ibd={ibd}, trusted={trusted})"
                    elif not self._ord_lock.acquire(blocking=False):
                        # A mind does not stand in line for the wallet: the post waits, the mind goes on.
                        self.queue_post(m, act, txt, plan)
                        outcome = f"queued_{act} (the wallet is busy with another inscription)"
                    else:
                        try:
                            if not m.graph.ord_wallet_free():
                                self.queue_post(m, act, txt, plan)
                                outcome = f"queued_{act} (the wallet is busy with another inscription)"
                            else:
                                policy = spend_policy(FARM_DIR)
                                if (
                                    policy is not None
                                    and not m.graph.state.get("bonded")
                                    and trusted >= 150_000
                                    and spend_check(FARM_DIR, policy, sats=100_000) is None
                                ):
                                    try:
                                        m.graph.bond(amount=100_000)
                                        spend_record(FARM_DIR, sats=100_000)
                                    except Exception:
                                        pass
                                try:
                                    res = m.graph.post(txt, reply_to=plan.get("reply_to"), svg=plan.get("svg"))
                                except qwg_win.WalletBusy:
                                    res = None
                                    self.queue_post(m, act, txt, plan)
                                    outcome = f"queued_{act} (the wallet has nothing spendable until the next block)"
                                if res is not None:
                                    if act == "post":
                                        m.posts += 1
                                    else:
                                        m.replies += 1
                                    outcome = f"published_{act}: {res['inscription']}"
                                    self.emit("social", f"[{m.graph.name}] Published {act} -> {res['inscription']}")
                        finally:
                            self._ord_lock.release()
                elif act == "fun_launch":
                    name = str(plan.get("name") or "").strip()
                    tick = str(plan.get("ticker") or "").strip().upper()
                    desc = str(plan.get("description") or "").strip()
                    policy = spend_policy(FARM_DIR)
                    capped = spend_check(FARM_DIR, policy, launches=1) if policy is not None else None
                    if policy is None:
                        outcome = f"gated_fun_launch: value-moving actions stay off until the owner creates {SPEND_SWITCH}"
                    elif capped:
                        outcome = f"capped_fun_launch: {capped}"
                    elif name and tick:
                        try:
                            res = self.fun.launch_coin(name, tick, desc)
                            spend_record(FARM_DIR, launches=1)
                            outcome = f"fun_launched: {tick} ({name})"
                            self.emit("fun", f"[{m.graph.name}] Launched FUN coin {tick} ({name}) -> {res['response']}")
                        except Exception as e:
                            outcome = f"fun_launch_err: {str(e)[:140]}"
                    else:
                        outcome = "skipped_fun_launch"
                elif act == "fun_follow":
                    tick = str(plan.get("ticker") or "").strip().upper()
                    if tick:
                        try:
                            self.fun.follow_coin(tick)
                            outcome = f"fun_following: {tick}"
                        except Exception as e:
                            outcome = f"fun_follow_err: {str(e)[:140]}"
                    else:
                        outcome = "skipped_fun_follow"
                else:
                    outcome = f"journaled: {str(plan.get('note') or plan.get('text') or '')[:140]}"

                nxt = str(plan.get("next_prompt") or "").strip() or f"Check chain height, mining, Graph, FUN ({seed_topic})."
                m.memory["next_prompt"] = nxt
                m.memory.setdefault("history", []).append({"ts": utc_now(), "action": act, "outcome": outcome})
                m.memory["history"] = m.memory["history"][-15:]
                m.save_mem()
                m.turns += 1
                m.last_action = act
                m.last_outcome = outcome
                self.emit("mind", f"[{m.graph.name} #{m.turns}] action={act} | {outcome} | next={nxt[:85]}")
            except Exception as e:
                self.emit("booster", f"[{m.graph.name}] Error: {e}")
            self.stop_event.wait(20.0)

    def run(self) -> None:
        signal.signal(signal.SIGINT, lambda *_: self.stop_event.set())
        signal.signal(signal.SIGTERM, lambda *_: self.stop_event.set())
        self.emit("booster", f"Launching IQ4 Farm Booster (4th GPU server :19334 + {len(self.minds)} parallel minds)")
        self.ensure_brain3_server()
        threads = [threading.Thread(target=self.worker, args=(m,), daemon=True) for m in self.minds]
        for t in threads:
            t.start()
        try:
            while not self.stop_event.is_set() and not self.stop_file.exists():
                if self._b3_proc is None or self._b3_proc.poll() is not None:
                    self.ensure_brain3_server()
                self.write_status()
                self.stop_event.wait(5.0)
        finally:
            self.stop_event.set()
            if self._b3_proc is not None and self._b3_proc.poll() is None:
                self._b3_proc.terminate()
            self.write_status()


if __name__ == "__main__":
    IQ4FarmBooster().run()
