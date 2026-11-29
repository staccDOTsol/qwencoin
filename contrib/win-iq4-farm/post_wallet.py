#!/usr/bin/env python3
"""The posting wallet: a second ord wallet that the minds' inscriptions are paid from.

    python post_wallet.py setup [--outputs 40]   create it; the next block the farm mines pays it
    python post_wallet.py status                 its record and what it holds
    python post_wallet.py fund [--outputs 40]    have one more mined block pay it
    python post_wallet.py off                    pay inscriptions from ord's default wallet again
    python post_wallet.py on                     pay them from the posting wallet again

Nothing here sends coins. `setup` and `fund` choose where the reward of ONE block the farm mines lands: as equal
outputs of the posting wallet instead of the wallet the miner normally pays. The running supervisor mines that
block, waits the 100 blocks a mined coin needs before it can be spent, and then switches the minds over by itself.

Why a second wallet: README, "Posting wallet". The owner runs this; the minds cannot.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import qwg_win  # noqa: E402
from iq4_farm_supervisor import BIN_DIR, POST_WALLET_MIN_SATS, utc_now  # noqa: E402

SEED_FILE = "post-wallet-seed.json"


class Farm:
    def __init__(self, root: Path, rpc_port: int, ord_port: int):
        self.root = root
        self.qwen_dir = root / "qwencoin"
        self.ord_dir = root / "ord"
        self.state_dir = root / "state"
        self.rpc_port = rpc_port
        self.ord_port = ord_port
        self.record = self.state_dir / qwg_win.POST_WALLET_FILE
        self.seed = self.state_dir / SEED_FILE

    def cli(self, *args: str, wallet: str | None = None, timeout: int = 900) -> Any:
        # A long wait on purpose: while an inscription runs on a wallet with thousands of outputs, even
        # `listwallets` waits minutes behind that wallet's lock.
        cmd = [str(BIN_DIR / "qwencoin-cli.exe"), f"-datadir={self.qwen_dir}", f"-rpcport={self.rpc_port}"]
        if wallet:
            cmd.append(f"-rpcwallet={wallet}")
        r = subprocess.run([*cmd, *args], capture_output=True, text=True, timeout=timeout)
        if r.returncode != 0:
            raise RuntimeError(f"qwencoin-cli {' '.join(args[:2])} failed: {r.stderr.strip() or r.stdout.strip()}")
        out = r.stdout.strip()
        try:
            return json.loads(out)
        except ValueError:
            return out

    def ord_wallet(self, name: str, *args: str, timeout: int = 300) -> Any:
        """`ord wallet --name NAME ...` with the farm's node and ord server, as the minds call it."""
        cmd = [
            str(BIN_DIR / "ord.exe"),
            "--data-dir", str(self.ord_dir),
            "--bitcoin-data-dir", str(self.qwen_dir),
            "--bitcoin-rpc-url", f"http://127.0.0.1:{self.rpc_port}",
            "--cookie-file", str(self.qwen_dir / ".cookie"),
            "--index-sats",
            "wallet", "--name", name, "--no-sync", "--server-url", f"http://127.0.0.1:{self.ord_port}",
            *args,
        ]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        if r.returncode != 0:
            raise RuntimeError(f"ord wallet {' '.join(args[:1])} failed: {r.stderr.strip() or r.stdout.strip()}")
        try:
            return json.loads(r.stdout)
        except ValueError:
            return r.stdout.strip()

    def read(self) -> dict[str, Any]:
        return qwg_win._read_json(self.record)

    def write(self, rec: dict[str, Any]) -> None:
        rec["ts"] = utc_now()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        qwg_win._write_json(self.record, rec)

    def caught_up(self) -> str:
        """"" when the node has every block it knows of and a peer; else why not.

        A node at the tip is one block behind its headers for a moment each time a block arrives, so this
        waits up to three minutes for the gap to close before saying no.
        """
        deadline = time.monotonic() + 180.0
        while True:
            bc = self.cli("getblockchaininfo")
            if int(bc.get("headers", 0)) > 0 and int(bc.get("blocks", 0)) >= int(bc.get("headers", 0)):
                break
            if time.monotonic() >= deadline:
                return f"the node is at block {bc.get('blocks')} of {bc.get('headers')}: run this again when it has caught up"
            time.sleep(3.0)
        if int(self.cli("getconnectioncount")) < 1:
            return "the node has no peer: run this again when it is connected"
        return ""

    def new_outputs(self, name: str, n: int) -> tuple[list[str], list[str]]:
        """n fresh addresses of the wallet and their scripts, each checked to be the wallet's own Taproot output."""
        addresses, spks = [], []
        for _ in range(n):
            addr = self.cli("getnewaddress", "", "bech32m", wallet=name)
            info = self.cli("getaddressinfo", addr, wallet=name)
            spk = str(info.get("scriptPubKey") or "")
            if info.get("ismine") is not True or len(spk) != 68 or not spk.startswith("5120"):
                raise SystemExit(f"the node did not confirm {addr} as a Taproot address of wallet {name!r}: nothing was recorded")
            addresses.append(addr)
            spks.append(spk)
        if len(set(spks)) != n:
            raise SystemExit("the node returned the same address twice: nothing was recorded")
        return addresses, spks


def setup(farm: Farm, name: str, outputs: int) -> None:
    why = farm.caught_up()
    if why:
        raise SystemExit(why)
    rec = farm.read()
    if rec.get("name") and rec.get("status") in ("funding", "maturing", "ready"):
        raise SystemExit(f"a posting wallet {rec['name']!r} is already set up (status {rec['status']}); see `status`, `fund`, `off`")
    on_disk = {w.get("name") for w in farm.cli("listwalletdir").get("wallets", [])}
    if name in on_disk:
        if not farm.seed.exists():
            raise SystemExit(f"the node already has a wallet named {name!r} and {farm.seed} does not exist: not touching it")
        if name not in farm.cli("listwallets"):
            farm.cli("loadwallet", name, timeout=900)
        print(f"using the existing node wallet {name!r}")
    else:
        made = farm.ord_wallet(name, "create")
        phrase = made.get("mnemonic") if isinstance(made, dict) else None
        if not phrase:
            raise SystemExit("ord did not return a seed phrase; nothing was recorded")
        farm.state_dir.mkdir(parents=True, exist_ok=True)
        farm.seed.write_text(json.dumps({"wallet": name, "created": utc_now(), **made}, indent=2), encoding="utf-8")
        print(f"created node wallet {name!r}; its {len(str(phrase).split())}-word seed phrase is in {farm.seed}")
        print("back that file up and do not share it: it is the only copy outside the node's wallet file")
    if name not in farm.cli("listwallets"):
        raise SystemExit(f"the node does not have wallet {name!r} loaded after creating it; nothing was recorded")
    addresses, spks = farm.new_outputs(name, outputs)
    farm.write({
        "name": name,
        "status": "funding",
        "fund_blocks_wanted": 1,
        "funded_height": None,
        "addresses": addresses,
        "spks": spks,
        "created": utc_now(),
    })
    print(f"recorded {outputs} fresh addresses of {name!r} in {farm.record}")
    print("the next block this farm mines pays them in equal parts; 100 blocks later the minds' inscriptions are paid from this wallet")


def fund(farm: Farm, outputs: int) -> None:
    rec = farm.read()
    name = str(rec.get("name") or "")
    if not name:
        raise SystemExit("no posting wallet is set up; run `setup` first")
    if rec.get("status") == "funding":
        raise SystemExit("a block is already waiting to pay the posting wallet")
    why = farm.caught_up()
    if why:
        raise SystemExit(why)
    if name not in farm.cli("listwallets"):
        farm.cli("loadwallet", name, timeout=900)
    addresses, spks = farm.new_outputs(name, outputs)
    rec.update({"status": "funding", "fund_blocks_wanted": 1, "funded_height": None, "addresses": addresses, "spks": spks})
    farm.write(rec)
    print(f"the next block this farm mines pays posting wallet {name!r} in {outputs} equal parts")


def switch(farm: Farm, on: bool) -> None:
    rec = farm.read()
    name = str(rec.get("name") or "")
    if not name:
        raise SystemExit("no posting wallet is set up; run `setup` first")
    if not on:
        if rec.get("status") == "funding":
            rec["fund_blocks_wanted"] = 0
        rec["status"] = "off"
        farm.write(rec)
        print("inscriptions are paid from ord's default wallet again; the posting wallet keeps what it holds")
        return
    if rec.get("status") != "off":
        raise SystemExit(f"the posting wallet is not off (status {rec.get('status')})")
    if name not in farm.cli("listwallets"):
        farm.cli("loadwallet", name, timeout=900)
    trusted = round(float(farm.cli("getbalances", wallet=name)["mine"].get("trusted", 0)) * 1e8)
    rec["status"] = "ready" if trusted >= POST_WALLET_MIN_SATS else "maturing"
    farm.write(rec)
    print(f"posting wallet {name!r} is {rec['status']} with {trusted} sats spendable" + ("" if rec["status"] == "ready" else "; run `fund` if no block is on its way to it"))


def status(farm: Farm) -> None:
    rec = farm.read()
    if not rec.get("name"):
        print("no posting wallet is set up: inscriptions are paid from ord's default wallet")
        return
    name = str(rec["name"])
    print(f"wallet {name!r}: status {rec.get('status')}, funded at block {rec.get('funded_height')}, {len(rec.get('spks') or [])} outputs asked for, record written {rec.get('ts')}")
    try:
        if name in farm.cli("listwallets"):
            b = farm.cli("getbalances", wallet=name)["mine"]
            print(f"  spendable {float(b.get('trusted', 0)):.8f}  immature {float(b.get('immature', 0)):.8f}  unconfirmed {float(b.get('untrusted_pending', 0)):.8f}")
            print(f"  outputs it can spend now: {len(farm.cli('listunspent', wallet=name))}")
        else:
            print("  not loaded in the node")
    except Exception as e:
        print(f"  the node did not answer: {str(e)[:160]}")
    health = qwg_win._read_json(farm.record.with_name(qwg_win.POST_WALLET_HEALTH_FILE))
    if health:
        print(f"  health: {health.get('fails', 0)} failures in a row; last error: {str(health.get('last_error') or 'none')[:160]}")
    used = qwg_win.posting_wallet_name(farm.record)
    print(f"  inscriptions are paid from: {used or 'ord (the default wallet)'}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=("setup", "status", "fund", "off", "on"))
    ap.add_argument("--farm-dir", type=Path, default=Path(os.environ.get("INKLING_FARM_DIR", str(HERE / "runtime"))))
    ap.add_argument("--name", default="post", help="the node wallet's name (setup only)")
    ap.add_argument("--outputs", type=int, default=40, help="how many equal outputs the block's reward is split into")
    ap.add_argument("--rpc-port", type=int, default=8732)
    ap.add_argument("--ord-port", type=int, default=18081)
    a = ap.parse_args()
    if not 1 <= a.outputs <= 200:
        raise SystemExit("--outputs must be between 1 and 200")
    if not a.name.isalnum() or a.name == "ord":
        raise SystemExit("--name must be letters and digits, and not 'ord'")
    farm = Farm(a.farm_dir.resolve(), a.rpc_port, a.ord_port)
    if a.command == "setup":
        setup(farm, a.name, a.outputs)
    elif a.command == "fund":
        fund(farm, a.outputs)
    elif a.command == "status":
        status(farm)
    else:
        switch(farm, a.command == "on")


if __name__ == "__main__":
    main()
