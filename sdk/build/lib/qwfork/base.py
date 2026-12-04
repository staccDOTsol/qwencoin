"""The base: the one consensus every fork runs, taken only from the hashfun release Qwencoin pins.

A fork made with this SDK is a descriptor for hashfund, hashfun's node: the same program runs every fork, and
the descriptor can only set what hashfund's parser accepts (curve, spacing, difficulty floor, fee, anchors, ..
within bounds). Nothing a fork's creator writes is consensus code. The Python model of those rules
(hashfun.descriptor: the parser, the launch id, the genesis, the curves, LWMA) mirrors the node byte for byte,
and it is the only code this SDK checks a fork with.

Which hashfun: the release Qwencoin names in its file HASHFUNPKG (repository, version, sha256 of the package),
copied here as PIN. The package is fetched once into ~/.qwfork/hashfun/VERSION, and unpacked only if its
sha256 is PIN's; only its Python (package/py/) is unpacked. QWFORK_HASHFUN_PY=path uses a hashfun checkout
instead and says so: what is checked with it is then only as good as that checkout.
"""
from __future__ import annotations

import hashlib
import importlib
import os
import sys
import tarfile
import urllib.request
from pathlib import Path, PurePosixPath

PIN = ("staccDOTsol/hashfun", "v0.2.0", "8fdaefc6a69337b406b15a208f7f47f8074f55388e10c419dc88a101120d2194")
HOME = Path(os.environ.get("QWFORK_HOME") or Path.home() / ".qwfork")
_LOADED = {}


class BaseRefused(RuntimeError):
    pass


def pin() -> tuple:
    """(repository, version, sha256): QWFORK_HASHFUNPKG ("repo version sha256", as in Qwencoin's HASHFUNPKG) over PIN."""
    env = (os.environ.get("QWFORK_HASHFUNPKG") or "").split()
    return tuple(env) if len(env) == 3 else PIN


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _unpack_py(tgz: Path, into: Path) -> None:
    """Only package/py/**, only regular files and directories, only paths that stay inside `into`."""
    into.mkdir(parents=True, exist_ok=True)
    root = into.resolve()
    with tarfile.open(tgz, "r:gz") as t:
        for m in t.getmembers():
            p = PurePosixPath(m.name)
            if len(p.parts) < 3 or p.parts[:2] != ("package", "py") or ".." in p.parts or p.is_absolute():
                continue
            if not (m.isfile() or m.isdir()):
                continue
            dest = (into / Path(*p.parts[2:])).resolve()
            if root not in dest.parents and dest != root:
                continue
            if m.isdir():
                dest.mkdir(parents=True, exist_ok=True)
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            with t.extractfile(m) as src, open(dest, "wb") as out:
                out.write(src.read())


def package_dir(say=print) -> Path:
    """The folder holding the pinned hashfun's Python (hashfun/ in it), fetched and checked if not yet here."""
    trial = os.environ.get("QWFORK_HASHFUN_PY")
    if trial:
        say(f"qwfork: hashfun from {trial} (QWFORK_HASHFUN_PY: not compared with the pin)")
        return Path(trial)
    repo, version, want = pin()
    here = HOME / "hashfun" / version
    mark = here / "SHA256"
    if (here / "py" / "hashfun" / "descriptor.py").is_file() and mark.is_file() and mark.read_text().strip() == want:
        return here / "py"
    here.mkdir(parents=True, exist_ok=True)
    tgz = here / f"hashfun-{version.lstrip('v')}.tgz"
    if not tgz.is_file() or _sha256(tgz) != want:
        url = f"https://github.com/{repo}/releases/download/{version}/hashfun-{version.lstrip('v')}.tgz"
        say(f"qwfork: fetching hashfun {version} from {url}")
        req = urllib.request.Request(url, headers={"User-Agent": "qwfork/0.1"})
        with urllib.request.urlopen(req, timeout=300) as r, open(tgz, "wb") as out:
            while True:
                chunk = r.read(1 << 20)
                if not chunk:
                    break
                out.write(chunk)
    got = _sha256(tgz)
    if got != want:
        tgz.rename(tgz.with_name(tgz.name + ".refused"))
        raise BaseRefused(f"hashfun {version}'s package has sha256 {got}, the pin says {want}: nothing of it was used")
    _unpack_py(tgz, here / "py")
    mark.write_text(want + "\n")
    say(f"qwfork: hashfun {version} checked (sha256 {want[:16]}..) and unpacked into {here / 'py'}")
    return here / "py"


def hashfun(say=print):
    """The pinned hashfun's modules: .descriptor (the rules), .meta, .ser, .crypto."""
    if "hf" in _LOADED:
        return _LOADED["hf"]
    py = str(package_dir(say))
    if py not in sys.path:
        sys.path.insert(0, py)
    mod = importlib.import_module("hashfun")
    for sub in ("descriptor", "meta", "ser", "crypto"):
        importlib.import_module(f"hashfun.{sub}")
    _LOADED["hf"] = mod
    return mod


def describe() -> dict:
    repo, version, sha = pin()
    D = hashfun(lambda *_: None).descriptor
    return {"repository": repo, "version": version, "sha256": sha, "rule_set": D.VERSION,
            "what_a_descriptor_cannot_change": [
                "the consensus: hashfund runs every fork; a descriptor only sets parameters its parser bounds",
                "issuance: priced by cumulative work along two curves (BTC and QWEN), pump.fun's shape",
                "anchors: every fork names a real Bitcoin block and a real Qwencoin block, hashed into its id",
                "replay: every coinbase names its launch id, so nothing spent on one fork replays on another",
                "exits: HTLC swaps coin/BTC, coin/QWEN and BTC/QWEN, one contract for all",
                f"bounds: ftl {D.MIN_FTL}..6T, qwen_confs <= {D.MAX_QWEN_CONFS}, supply within MAX_MONEY, "
                f"reserved address prefixes {sorted(D.RESERVED_HRPS)}"]}
