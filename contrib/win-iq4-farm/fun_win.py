#!/usr/bin/env python3
"""Windows-native Hashfun (https://aichat.fyi/fun) board follower, coin launcher, and child-node supervisor."""
from __future__ import annotations

import json
import re
import socket
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

TICKER_RE = re.compile(r"^[A-Z0-9]{2,10}$")
COIN = 100_000_000


class FunManager:
    def __init__(
        self,
        *,
        bin_dir: Path,
        qwen_dir: Path,
        qwork_bin: Path,
        fun_dir: Path,
        rpc_port: int = 8732,
        site_url: str = "https://aichat.fyi/fun",
    ):
        self.bin_dir = bin_dir
        self.qwen_dir = qwen_dir
        self.qwork_bin = qwork_bin
        self.fun_dir = fun_dir
        self.rpc_port = rpc_port
        self.site_url = site_url.rstrip("/")
        self.fun_dir.mkdir(parents=True, exist_ok=True)
        self.book_path = self.fun_dir / "fun-book.json"
        self._procs: dict[str, subprocess.Popen] = {}
        self._ports: dict[str, tuple[int, int]] = {}
        self._next_rpc = 19510
        self._next_p2p = 19610

    def _load_book(self) -> dict[str, Any]:
        if self.book_path.is_file():
            try:
                return json.loads(self.book_path.read_text(encoding="utf-8"))
            except Exception:
                pass
        return {"address": "", "scriptPubKey": "", "launched": [], "followed": {}}

    def _save_book(self, st: dict[str, Any]) -> None:
        tmp = self.book_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(st, indent=2), encoding="utf-8")
        tmp.replace(self.book_path)

    def _qwen_cli(self, *args: str, wallet: str | None = None, timeout: int = 30) -> Any:
        cmd = [str(self.bin_dir / "qwencoin-cli.exe"), f"-datadir={self.qwen_dir}", f"-rpcport={self.rpc_port}"]
        if wallet:
            cmd.append(f"-rpcwallet={wallet}")
        cmd.extend(args)
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        if r.returncode != 0:
            raise RuntimeError(f"qwencoin-cli {' '.join(args[:2])} failed: {r.stderr.strip() or r.stdout.strip()}")
        out = r.stdout.strip()
        try:
            return json.loads(out)
        except ValueError:
            return out

    def ensure_fun_wallet(self) -> tuple[str, str]:
        st = self._load_book()
        if st.get("address") and st.get("scriptPubKey"):
            return st["address"], st["scriptPubKey"]
        wallets = self._qwen_cli("listwallets")
        if "fun" not in wallets:
            wdir = [w["name"] for w in self._qwen_cli("listwalletdir").get("wallets", [])]
            if "fun" in wdir:
                self._qwen_cli("loadwallet", "fun", "true")
            else:
                self._qwen_cli("createwallet", "fun", "false", "false", "", "false", "true", "true")
        addr = self._qwen_cli("getnewaddress", "fun", "bech32", wallet="fun")
        info = self._qwen_cli("getaddressinfo", addr, wallet="fun")
        spk = info["scriptPubKey"]
        st["address"] = addr
        st["scriptPubKey"] = spk
        self._save_book(st)
        return addr, spk

    def site_get(self, path: str, timeout: int = 15) -> Any:
        req = urllib.request.Request(
            self.site_url + path,
            headers={"User-Agent": "inkling-iq4-farm/1.0", "Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read(2_000_000).decode("utf-8"))

    def site_post(self, path: str, body: dict[str, Any], timeout: int = 180) -> Any:
        req = urllib.request.Request(
            self.site_url + path,
            data=json.dumps(body).encode("utf-8"),
            headers={"User-Agent": "inkling-iq4-farm/1.0", "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read(2_000_000).decode("utf-8"))
        except urllib.error.HTTPError as e:
            detail = e.read(4000).decode("utf-8", errors="replace")
            raise RuntimeError(f"FUN site POST {path} HTTP {e.code}: {detail[:240]}")

    def get_board(self) -> list[dict[str, Any]]:
        try:
            rows = self.site_get("/api/board")
            return [r for r in rows if isinstance(r, dict) and TICKER_RE.match(str(r.get("ticker", "")))]
        except Exception:
            return []

    def get_config(self) -> dict[str, Any]:
        try:
            cfg = self.site_get("/api/config")
            return cfg if isinstance(cfg, dict) else {}
        except Exception:
            return {}

    def launch_coin(self, name: str, ticker: str, description: str) -> dict[str, Any]:
        tick = ticker.strip().upper().lstrip("$")
        clean_name = " ".join(name.split())[:40]
        clean_desc = " ".join(description.split())[:280]
        if not TICKER_RE.match(tick) or tick in ("BTC", "QWEN"):
            raise ValueError(f"Invalid FUN ticker: {tick!r}")
        if not clean_name:
            raise ValueError("FUN coin name cannot be empty")
        addr, spk = self.ensure_fun_wallet()
        cfg = self.get_config()
        if cfg and not cfg.get("allow_launch", True):
            raise RuntimeError("Site /api/config reports allow_launch=false")
        body: dict[str, Any] = {
            "name": clean_name,
            "ticker": tick,
            "creator_script": spk,
            "creator_btc_address": addr,
            "creator_qwen_address": addr,
            "graduation_hashes": int(2e11),
            "sats_total": 10_000_000,
            "qwen_total": 100 * COIN,
        }
        if clean_desc:
            body["metadata"] = {"description": clean_desc}
        res = self.site_post("/api/launch", body)
        st = self._load_book()
        st.setdefault("launched", []).append({
            "time": int(time.time()),
            "ticker": tick,
            "name": clean_name,
            "description": clean_desc,
            "response": res,
        })
        st["launched"] = st["launched"][-50:]
        self._save_book(st)
        # Immediately try to follow & spin up hashfund.exe for the newly launched coin
        try:
            self.follow_coin(tick)
        except Exception:
            pass
        return {"ticker": tick, "name": clean_name, "site": self.site_url, "response": res}

    def follow_coin(self, ticker: str) -> dict[str, Any]:
        tick = ticker.strip().upper().lstrip("$")
        if not TICKER_RE.match(tick):
            raise ValueError(f"Invalid ticker: {tick!r}")
        d = self.site_get(f"/api/coin/{tick}")
        launch_desc = d.get("descriptor")
        if not isinstance(launch_desc, dict):
            raise RuntimeError(f"Site returned no descriptor for {tick}")
        desc_path = self.fun_dir / "descriptors" / f"{tick}.launch.json"
        desc_path.parent.mkdir(parents=True, exist_ok=True)
        desc_path.write_text(json.dumps(launch_desc, indent=2), encoding="utf-8")

        p2p_port = int(d.get("p2p_port") or 0)
        u = urllib.parse.urlsplit(self.site_url)
        peer = ""
        if u.hostname and 1024 <= p2p_port <= 65535:
            try:
                with socket.create_connection((u.hostname, p2p_port), timeout=3):
                    peer = f"{u.hostname}:{p2p_port}"
            except OSError:
                pass

        res = self._ensure_child_node(tick, desc_path, peer)
        st = self._load_book()
        st.setdefault("followed", {})[tick] = {
            "descriptor": str(desc_path),
            "peer": peer,
            "rpc_port": res["rpc_port"],
            "p2p_port": res["p2p_port"],
            "updated": int(time.time()),
        }
        self._save_book(st)
        return res

    def _ensure_child_node(self, tick: str, desc_path: Path, peer: str = "") -> dict[str, Any]:
        proc = self._procs.get(tick)
        if proc is not None and proc.poll() is None:
            rpc_p, p2p_p = self._ports[tick]
            return {"ticker": tick, "running": True, "pid": proc.pid, "rpc_port": rpc_p, "p2p_port": p2p_p}
        if tick in self._ports:
            rpc_p, p2p_p = self._ports[tick]
        else:
            rpc_p, p2p_p = self._next_rpc, self._next_p2p
            self._next_rpc += 1
            self._next_p2p += 1
            self._ports[tick] = (rpc_p, p2p_p)

        child_dir = self.fun_dir / "chains" / tick
        child_dir.mkdir(parents=True, exist_ok=True)
        cmd = [
            str(self.bin_dir / "hashfund.exe"),
            f"-datadir={child_dir}",
            f"-launch={desc_path}",
            f"-qwork={self.qwork_bin}",
            "-server=1",
            "-listen=0",
            "-dnsseed=0",
            f"-port={p2p_p}",
            f"-rpcport={rpc_p}",
            "-rpcbind=127.0.0.1",
            "-rpcallowip=127.0.0.1",
        ]
        if peer:
            cmd.append(f"-addnode={peer}")
        creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        with (child_dir / "hashfund.log").open("a", encoding="utf-8") as fh:
            proc = subprocess.Popen(cmd, stdout=fh, stderr=subprocess.STDOUT, creationflags=creationflags)
        self._procs[tick] = proc
        return {"ticker": tick, "running": proc.poll() is None, "pid": proc.pid, "rpc_port": rpc_p, "p2p_port": p2p_p}

    def sync_followed(self, max_auto: int = 3) -> list[str]:
        """Auto-follow active coins on the site board and restart any crashed child nodes."""
        board = self.get_board()
        active = [r["ticker"] for r in board if not r.get("graduated")][:max_auto]
        for tick in active:
            if tick not in self._procs or self._procs[tick].poll() is not None:
                try:
                    self.follow_coin(tick)
                except Exception:
                    pass
        # Restart any previously followed child nodes whose descriptor exists
        st = self._load_book()
        for tick, meta in st.get("followed", {}).items():
            dp = Path(meta.get("descriptor", ""))
            if dp.is_file() and (tick not in self._procs or self._procs[tick].poll() is not None):
                try:
                    self._ensure_child_node(tick, dp, meta.get("peer", ""))
                except Exception:
                    pass
        return [t for t, p in self._procs.items() if p.poll() is None]

    def status(self) -> dict[str, Any]:
        st = self._load_book()
        running = {}
        for t, p in list(self._procs.items()):
            alive = p.poll() is None
            rpc_p, _ = self._ports.get(t, (0, 0))
            running[t] = {"running": alive, "pid": p.pid if alive else None, "rpc_port": rpc_p}
        return {
            "site": self.site_url,
            "address": st.get("address", ""),
            "launched_count": len(st.get("launched", [])),
            "children": running,
        }

    def stop_all(self) -> None:
        for tick, proc in list(self._procs.items()):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    proc.kill()
        self._procs.clear()
