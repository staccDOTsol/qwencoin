"""Run three recorded QWork headers through exec/qwork.c in a temporary directory."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
EXEC = HERE.parents[1] / "exec"
VECTORS_SHA256 = "f25b330d24fdb92d1081fd503a355779357bd401e9f5c45fdcdc3db71f4d52b6"


def sha256d(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def verify(table_path):
    table = Path(table_path).resolve(strict=True)
    raw = (HERE / "vectors.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != VECTORS_SHA256:
        raise ValueError("QWork vectors changed")
    ref = json.loads(raw)
    if table.stat().st_size != 528482328:
        raise ValueError("QWork table size mismatch")
    digest = hashlib.sha256()
    with table.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    if digest.hexdigest() != ref["table_sha256"]:
        raise ValueError("QWork table digest mismatch")

    headers = [bytes.fromhex(s["header"]) for s in ref["samples"]]
    seeds = [sha256d(h[:76] + bytes(4)) for h in headers]
    pairs = b"".join(seed + h[76:] for seed, h in zip(seeds, headers))
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / "check"
        subprocess.run([os.environ.get("CC", "cc"), "-O3", "-std=c11", "-I", str(EXEC),
                        str(EXEC / "qwork.c"), str(HERE / "native.c"), "-o", str(exe)],
                       check=True, timeout=60)
        folded = subprocess.run([str(exe), str(table)], input=pairs,
                                stdout=subprocess.PIPE, check=True, timeout=60).stdout
    if len(folded) != 96:
        raise ValueError("Incomplete native results")

    results = []
    for i, (sample, header, seed) in enumerate(zip(ref["samples"], headers, seeds)):
        block_id = sha256d(header)[::-1].hex()
        masked = bytes(a ^ b for a, b in zip(seed, folded[i * 32:(i + 1) * 32]))
        work = hashlib.sha256(masked).digest()[::-1].hex()
        bits = int.from_bytes(header[72:76], "little")
        target = (bits & 0x7fffff) << (8 * ((bits >> 24) - 3))
        if block_id != sample["hash"] or work != sample["work"] or int(work, 16) > target:
            raise ValueError(f'Native QWork mismatch at height {sample["height"]}')
        results.append({"height": sample["height"], "work": work, "hash": block_id})
    return results


if __name__ == "__main__":
    import argparse
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("table")
    print(json.dumps(verify(args.parse_args().table), indent=2))
