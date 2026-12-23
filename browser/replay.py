"""Validate both complete, original preview forks with released qwencoind."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import tarfile
from regtest import Node

PINS = {
    "linux-x86_64": "f38b7a89b7b20c0106898b7107b9ba0bb014567d6fe717b5af4a12afd3a2bcfb",
    "linux-aarch64": "dc57ee2a0c26cdab6542a987966023475af5e893cf2db56d80ebcb28ec4a956b",
    "macos-arm64": "bea01274a50917532fc103925e44927f237fb35191e61ae1c37e3803507ee210",
    "macos-x86_64": "68b33aae9b07dae3cd9e5fd0c9e269ee9573e5bd69141e238b7e6476af002312",
}
FIXTURE_SHA = "c0060165cbe2f2d871e98715b43da3f04e62e8ee6cdd82cf399731020acc3af3"


class QwencoinNode(Node):
    def _binary(self, directory):
        system = {"Darwin":"macos", "Linux":"linux"}[platform.system()]
        name = system + "-" + platform.machine()
        with self.archive.open("rb") as src:
            if hashlib.file_digest(src, "sha256").hexdigest() != PINS[name]:
                raise ValueError("Expected node-14 archive for " + name)
            src.seek(0)
            with tarfile.open(fileobj=src, mode="r|gz") as tar:
                for entry in tar:
                    path = Path(entry.name)
                    if (not entry.isfile() or len(path.parts) != 3 or path.parts[0] != name
                            or ".." in path.parts or not (path.parts[1] == "lib" or
                            (path.parts[1] in ("bin", "libexec") and path.name == "qwencoind"))):
                        continue
                    dest = directory / path
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(tar.extractfile(entry).read())
                    dest.chmod(0o700)
        return [str(directory / name / "bin" / "qwencoind")]


def replay(archive):
    raw = (Path(__file__).parent / "preview" / "regtest-fork.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != FIXTURE_SHA:
        raise ValueError("Preview fork digest mismatch")
    f = json.loads(raw)
    report = {"fixture": FIXTURE_SHA, "engine": "qwencoind node-14"}
    for branch in ("branchA","branchB"):
        with QwencoinNode(archive) as node:
            for row in f["common"] + f[branch]:
                expected = {"height":row["height"], "hash":row["hash"]}
                if node.accept(row["blockHex"]) != expected or node.block(row["height"]) != row["blockHex"]:
                    raise ValueError("Native replay mismatch")
            report[branch] = node.tip()
            if branch == "branchA":
                for row in f["branchB"]:
                    reason = node._rpc("submitblock", row["blockHex"])
                    if reason is not None and not (row["height"] == 102 and reason == "inconclusive"):
                        raise ValueError(f"Native reorg rejected at {row['height']}: {reason}")
                    if node._rpc("getblock", row["hash"], 0) != row["blockHex"]:
                        raise ValueError("Native did not store side branch")
                report["reorg"] = node.tip()
    if report["reorg"] != report["branchB"] or report["reorg"]["height"] != 103:
        raise ValueError("Reorg mismatch")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    print(json.dumps(replay(parser.parse_args().archive),indent=2))
