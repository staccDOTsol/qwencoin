"""Rebuild the browser kernel or regenerate the pinned fixtures, without a network."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
TABLE_SHA256 = "8f53884f7727e80b86f3ddf288d3c3f0f998f1c63b8cd4f0bdad182ddd3f2c03"
HEADERS_SHA256 = "2bb035545332ac92fa11b93a82d3744ab31cfa12b1574ad5ed882dc387a83cad"
LAYER_BYTES = 3 * 1024 * 3584 * 2


def checked_source():
    source = (ROOT / "exec/qwork.c").read_bytes()
    header = (ROOT / "exec/qwork.h").read_bytes()
    if (hashlib.sha256(source).hexdigest() != "200bd4b0cd801fdbe2d22432935dd0d991059b4aa5b0dffa3b449036cba9f7b0"
            or hashlib.sha256(header).hexdigest() != "ffde8184ea5db960663613fcd2019bb1af2192860d95ffaabfc467deccb2ef77"):
        raise ValueError("Review changed QWork kernel before rebuilding")
    return source.decode()


def build():
    # Lift the original arithmetic verbatim, leaving POSIX file I/O and allocation
    # to the host. The source pins make these section boundaries unambiguous.
    src = checked_source()
    with tempfile.TemporaryDirectory() as tmp:
        inc = Path(tmp)
        (inc / "kernel.inc").write_text(
            src[src.index("static uint64_t le64"):src.index("static uint32_t le32")]
            + src[src.index("static uint64_t rotl"):src.index("void qwork_eval")])
        (inc / "layer.inc").write_text(src[src.index("        matvec(G,"):src.index("    }\n    memset(out,")])
        (inc / "fold.inc").write_text(src[src.index("    for (int j = 0; j < n; j++)\n"):src.index("    free(x)")])
        subprocess.run([os.environ.get("CLANG", "clang"), "--target=wasm32", "-std=c11",
                        "-O3", "-msimd128", "-ffreestanding", "-Wall", "-Werror", "-I", tmp,
                        "-I", str(ROOT / "exec"), "-c", str(HERE / "stream.c"),
                        "-o", str(inc / "stream.o")], check=True)
        subprocess.run([os.environ.get("WASM_LD", "wasm-ld"), "--no-entry", "--export-memory",
                        "--initial-memory=23068672", "--max-memory=23068672",
                        "--export=buffer", "--export=start", "--export=layer", "--export=finish",
                        "--strip-all", str(inc / "stream.o"), "-o", str(inc / "qwork.wasm")], check=True)
        (HERE / "qwork.wasm").write_bytes((inc / "qwork.wasm").read_bytes())


def fixtures(table, headers):
    raw = headers.read_bytes()
    if hashlib.sha256(raw).hexdigest() != HEADERS_SHA256:
        raise ValueError("Unexpected hashfun historical header set")
    ref = json.loads(raw)
    if ref["table_sha256"] != TABLE_SHA256:
        raise ValueError("Reference table mismatch")
    layer_hashes = []
    with table.open("rb") as f:
        digest = hashlib.sha256(f.read(24))
        for _ in range(24):
            block = f.read(LAYER_BYTES)
            digest.update(block)
            layer_hashes.append(hashlib.sha256(block).hexdigest())
        if f.read(1) or digest.hexdigest() != TABLE_SHA256:
            raise ValueError("Unexpected QWork table")
    data = {"table_sha256": TABLE_SHA256, "headers_sha256": HEADERS_SHA256,
            "layers": layer_hashes,
            "samples": [x for x in ref["headers"] if x["height"] in (0, 2016, 6048)]}
    (HERE / "vectors.json").write_text(json.dumps(data, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixtures", nargs=2, metavar=("QWORK_BIN", "QWEN_HEADERS_JSON"), type=Path)
    args = parser.parse_args()
    if args.fixtures:
        fixtures(*args.fixtures)
    else:
        build()
