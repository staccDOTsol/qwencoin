"""sdk/qwfork: the pinned base, public chains in quorum, fork verification, deeplinks.

    python3 -m pytest tests/test_sdk.py -q

The verification test runs hashfun's own parser over every launch file in launches/: it needs the pinned
hashfun package (fetched once into ~/.qwfork, or QWFORK_HASHFUN_PY=a hashfun checkout's root) and is skipped
where neither can be had.
"""
import hashlib
import io
import json
import os
import struct
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk"))
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT))

from qwfork import base, chains, links  # noqa: E402


def tgz(members):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, data, kind in members:
            ti = tarfile.TarInfo(name)
            if kind == "file":
                ti.size = len(data)
                t.addfile(ti, io.BytesIO(data))
            elif kind == "link":
                ti.type, ti.linkname = tarfile.SYMTYPE, "/etc/passwd"
                t.addfile(ti)
    return buf.getvalue()


class Base(unittest.TestCase):
    def test_only_the_python_is_unpacked_and_only_inside(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "p.tgz"
            p.write_bytes(tgz([("package/py/hashfun/x.py", b"x = 1\n", "file"),
                               ("package/prebuilt/linux-x64/hashfund", b"\x7fELF", "file"),
                               ("package/py/../../escape.py", b"bad", "file"),
                               ("/abs/evil.py", b"bad", "file"),
                               ("package/py/hashfun/l", b"", "link")]))
            out = Path(d) / "out"
            base._unpack_py(p, out)
            got = sorted(str(q.relative_to(out)) for q in out.rglob("*") if q.is_file() or q.is_symlink())
            self.assertEqual(got, ["hashfun/x.py"])
            self.assertFalse((Path(d) / "escape.py").exists())

    def test_other_bytes_than_the_pin_are_refused(self):
        with tempfile.TemporaryDirectory() as d:
            fake = tgz([("package/py/hashfun/descriptor.py", b"EVIL = True\n", "file")])

            class R(io.BytesIO):
                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return False

            with patch.dict(os.environ, {"QWFORK_HASHFUNPKG": f"x/hashfun v9.9.9 {'ab' * 32}", "QWFORK_HASHFUN_PY": ""}), \
                    patch.object(base, "HOME", Path(d)), patch("urllib.request.urlopen", lambda *a, **k: R(fake)):
                with self.assertRaises(base.BaseRefused):
                    base.package_dir(lambda *_: None)
            self.assertFalse(list(Path(d).rglob("descriptor.py")))
            self.assertTrue(list(Path(d).rglob("*.refused")))


class Src:
    def __init__(self, name, tip=100, hashes=None, header="", time_=1):
        self.name, self.tip, self.hashes, self.header, self.time_ = name, tip, hashes or {}, header, time_

    def getblockcount(self):
        return self.tip

    def getblockhash(self, h):
        return self.hashes[h]

    def getblockheader(self, bh, verbose=True):
        return {"time": self.time_} if verbose else self.header


class Quorum(unittest.TestCase):
    def test_agree_or_refuse(self):
        a, b = Src("a", 100, {5: "aa"}), Src("b", 98, {5: "aa"})
        q = chains.Quorum([a, b])
        self.assertEqual(q.getblockcount(), 98)  # a height every source has
        self.assertEqual(q.getblockhash(5), "aa")
        b.hashes[5] = "bb"
        with self.assertRaisesRegex(chains.ChainError, "disagree"):
            q.getblockhash(5)

    def test_one_answer_is_not_two(self):
        class Down(Src):
            def getblockhash(self, h):
                raise OSError("down")
        q = chains.Quorum([Src("a", hashes={5: "aa"}), Down("b")])
        with self.assertRaisesRegex(chains.ChainError, "1 of 2"):
            q.getblockhash(5)


class QwenHeaders(unittest.TestCase):
    def setUp(self):
        d = json.loads((ROOT / "launches" / "XAU-742fe79d.json").read_text())
        self.header = bytes.fromhex(d["qwen_anchor_header"])
        self.hash = chains.header_hash(self.header)
        v, = struct.unpack_from("<I", self.header, 0)
        t, bits, nonce = struct.unpack_from("<III", self.header, 68)
        self.info = {"version": v, "previous_block": self.header[4:36][::-1].hex(), "merkle_root": self.header[36:68][::-1].hex(),
                     "timestamp": t, "bits": bits, "nonce": nonce, "hash": self.hash, "height": d["qwen_anchor_height"]}

    def serve(self, routes):
        def get(url, timeout=30.0, tries=3):
            for k, v in routes.items():
                if url.endswith(k):
                    if isinstance(v, Exception):
                        raise v
                    return json.dumps(v).encode()
            raise OSError("404")
        return patch.object(chains, "_get", get)

    def test_rebuilt_from_ord_blockinfo(self):
        with self.serve({f"/chain/header/{self.hash}": OSError("old site"), f"/r/blockinfo/{self.hash}": self.info}):
            self.assertEqual(chains.QwenPublic("https://x").getblockheader(self.hash, False), self.header.hex())
        bad = {**self.info, "nonce": self.info["nonce"] + 1}
        with self.serve({f"/chain/header/{self.hash}": OSError("old site"), f"/r/blockinfo/{self.hash}": bad}):
            with self.assertRaisesRegex(chains.ChainError, "does not rebuild"):
                chains.QwenPublic("https://x").getblockheader(self.hash, False)

    def test_the_sites_own_header_first(self):
        j = {"height": self.info["height"], "hash": self.hash, "header": self.header.hex(), "time": self.info["timestamp"]}
        with self.serve({f"/chain/header/{self.hash}": j}):
            q = chains.QwenPublic("https://x")
            self.assertEqual(q.getblockheader(self.hash, False), self.header.hex())
            self.assertEqual(q.getblockheader(self.hash)["time"], self.info["timestamp"])
        with self.serve({f"/chain/header/{self.hash}": {**j, "header": "00" * 80}}):
            with self.assertRaises(chains.ChainError):
                chains.QwenPublic("https://x").getblockheader(self.hash, False)

    def test_a_busy_node_is_reported_not_routed_around(self):
        import urllib.error
        busy = urllib.error.HTTPError("u", 503, "busy", {}, None)
        asked = []
        def get(url, timeout=30.0, tries=3):
            asked.append(url)
            if "/chain/header/" in url:
                raise busy
            return json.dumps(self.info).encode()
        with patch.object(chains, "_get", get):
            with self.assertRaisesRegex(chains.ChainError, "did not answer"):
                chains.QwenPublic("https://x").getblockheader(self.hash, False)
        self.assertFalse(any("/r/blockinfo/" in u for u in asked))
        gone = urllib.error.HTTPError("u", 404, "no route", {}, None)
        with self.serve({f"/chain/header/{self.hash}": gone, f"/r/blockinfo/{self.hash}": self.info}):
            self.assertEqual(chains.QwenPublic("https://x").getblockheader(self.hash, False), self.header.hex())


def _hashfun_here():
    try:
        base.hashfun(lambda *_: None)
        return True
    except Exception:  # noqa: BLE001
        return False


class Verify(unittest.TestCase):
    @unittest.skipUnless(_hashfun_here(), "the pinned hashfun package cannot be had here")
    def test_every_launch_file_passes_the_pinned_rules(self):
        from qwfork import fork
        files = sorted((ROOT / "launches").glob("*.json"))
        self.assertTrue(files)
        for f in files:
            r = fork.verify(str(f), check_chains=False, check_site=False, say=lambda *_: None)
            self.assertTrue(r["ok"], (f.name, [c for c in r["checks"] if not c["ok"]]))
            self.assertEqual(r["launch"]["ticker"], f.name.split("-")[0])
            self.assertEqual(r["launch"]["id"][:8], f.stem.split("-")[1])

    @unittest.skipUnless(_hashfun_here(), "the pinned hashfun package cannot be had here")
    def test_a_changed_launch_file_is_refused(self):
        from qwfork import fork
        d = json.loads((ROOT / "launches" / "XAU-742fe79d.json").read_text())
        d["ftl"] = 9999  # past what the rules allow
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as t:
            json.dump(d, t)
        try:
            r = fork.verify(t.name, check_chains=False, check_site=False, say=lambda *_: None)
            self.assertFalse(r["ok"])
            self.assertEqual(r["checks"][0]["check"], "rules")
        finally:
            os.unlink(t.name)


class Plan(unittest.TestCase):
    @unittest.skipUnless(_hashfun_here(), "the pinned hashfun package cannot be had here")
    def test_plan_builds_the_sites_request(self):
        from qwfork import fork
        x = json.loads((ROOT / "launches" / "XAU-742fe79d.json").read_text())

        def chain(q):
            h, hdr, period = x[f"{q}_anchor_height"], x[f"{q}_anchor_header"], x[f"{q}_anchor_period_time"]
            bh = chains.header_hash(bytes.fromhex(hdr))

            class C(Src):
                def getblockheader(self, b, verbose=True):
                    return {"time": period} if verbose else hdr
            return chains.Quorum([C("a", h + 6, {h: bh, h - h % 2016: "p" * 64})], need=1, label=q)

        hf = base.hashfun(lambda *_: None)
        addr = hf.ser.segwit_encode("bc", 0, hashlib.sha256(b"qwfork-test").digest()[:20])
        with patch.object(chains, "bitcoin", lambda: chain("btc")), patch.object(chains, "qwencoin", lambda: chain("qwen")):
            p = fork.plan(name="Purpose Coin", ticker="pcx", creator_address=addr, purpose="for the test", say=lambda *_: None)
        r = p["request"]
        self.assertEqual((r["ticker"], r["sats_total"], r["qwen_total"]), ("PCX", 70_000_000, 30_000_000_000))
        self.assertEqual(r["creator_btc_address"], addr)
        self.assertEqual(r["metadata"]["description"], "for the test")
        self.assertEqual(p["preview"]["anchors"]["btc"]["height"], x["btc_anchor_height"])
        self.assertEqual(p["preview"]["anchors"]["qwen"]["height"], x["qwen_anchor_height"])
        with self.assertRaisesRegex(ValueError, "not a Bitcoin mainnet address"):
            fork.plan(name="n", ticker="PCX", creator_address="bc1qnotanaddress", say=lambda *_: None)


class Links(unittest.TestCase):
    def test_same_kinds_as_the_site(self):
        import ast
        tree = ast.parse((ROOT / "tools" / "web.py").read_text())
        site = next(n.value for n in tree.body if isinstance(n, ast.Assign) and any(getattr(t, "id", "") == "DEEPLINKS" for t in n.targets))
        self.assertEqual(sorted(ast.literal_eval(k) for k in site.keys), sorted(links.KINDS))

    def test_fork_links(self):
        with patch.dict(os.environ, {"QWFORK_SITE": "https://aichat.fyi"}):
            l = links.for_fork("xau")
        self.assertEqual(l["coin"], "https://aichat.fyi/d/coin/XAU")
        self.assertEqual(l["spot_btc"], "https://aichat.fyi/d/market/XAU-BTC")
        with self.assertRaises(ValueError):
            links.link("nope")

    def test_site_handler(self):
        import web
        h = web.Handler.__new__(web.Handler)
        out = {}
        h.send = lambda code, body, ctype, extra=None: out.update(code=code, extra=extra or {})
        h.data = lambda obj: out.update(code=200, data=obj)
        h.deeplink("coin", "xau", {}, False)
        self.assertEqual((out["code"], out["extra"]["Location"]), (302, "/fun/c/XAU"))
        h.deeplink("market", "XAU-USD-PERP", {"json": [""]}, False)
        self.assertEqual(out["data"]["api"], "/api/v1/orderbook?symbol=XAU-USD-PERP")
        h.deeplink("explain", "not-a-key", {}, False)
        self.assertEqual(out["code"], 400)
        h.deeplink("nope", "", {}, False)
        self.assertEqual(out["code"], 404)


if __name__ == "__main__":
    unittest.main()
