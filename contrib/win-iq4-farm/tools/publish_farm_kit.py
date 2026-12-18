"""Build the portable iq4-farm kit from the working farm and publish it to the two Inkling repositories.

    python publish_farm_kit.py            build, audit and show what would change (nothing is sent)
    python publish_farm_kit.py --push     also commit to Hugging Face and verify what landed

Only backends/windows-x64-webgpu/iq4-farm/ and that folder's lines in STAGE-SHA256SUMS are touched. The
model card, SEEDS and every other file stay as they are on the Hub; the checksum file is patched from the
Hub's current copy, not rebuilt from this machine's staging folder, which may be behind.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import py_compile
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from huggingface_hub import CommitOperationAdd, HfApi, hf_hub_download

SRC_FARM = Path(r"C:\Users\User\qwork-gpu-farm\iq4-farm")
PUB_DIR = Path(__file__).resolve().parent
PUB_WIN = PUB_DIR / "payload" / "backends" / "windows-x64-webgpu"
DST_FARM = PUB_WIN / "iq4-farm"
REPO_PREFIX = "backends/windows-x64-webgpu/"
REPOS = [("iq4", "staccs/Inkling-2-Mini-QWork-IQ4"), ("q8", "staccs/Inkling-2-Mini-QWork-Q8")]

# Published as they are. farm.local.ps1 (this machine's paths), runtime\ and backups never go out.
COPY_AS_IS = [
    "README.md",
    "fun_win.py",
    "aichat_site.py",  # rails/site.py of the qwencoin repository, byte for byte
    "mind_tools.py",
    "post_wallet.py",  # the owner's tool for the posting wallet
    "farm_env.ps1",
    "farm_watchdog.ps1",
    "start_farm.ps1",
    "stop_farm.ps1",
    "farm_status.ps1",
    "enable_spend.ps1",
    "install_watchdog_task.ps1",
]

# The working copies name this machine's folders. Each replacement must match exactly once, or the build stops:
# a silent miss would publish a file that only runs here.
PORTABLE = {
    "qwg_win.py": [(
        '_BITCOIN_TF = Path(\n    r"C:\\Users\\User\\.gemini\\antigravity\\scratch\\inkling-windows-release\\src\\bitcoin-inq\\test\\functional"\n)',
        '_BITCOIN_TF = Path(os.environ.get("BITCOIN_TEST_FRAMEWORK_DIR", str(Path(__file__).resolve().parent / "vendor")))',
    )],
    "iq4_farm_supervisor.py": [(
        'BIN_DIR = Path(\n    r"C:\\Users\\User\\.gemini\\antigravity\\scratch\\inkling-windows-release\\stage\\backends\\windows-x64-webgpu\\bin"\n)\n'
        'QWORK_BIN = Path(r"C:\\Users\\User\\Downloads\\Inkling-Q8-HF\\backends\\windows-x64-webgpu\\model\\qwork.bin")\n'
        'ROCM_MINER = Path(r"C:\\Users\\User\\qwork-gpu-farm\\rocm-miner\\qwork-rocm-miner.exe")\n'
        'LLAMA_SERVER_EXE = Path(r"C:\\Users\\User\\inkling-amd-b12600\\runner\\llama-server.exe")\n'
        'IQ4_GGUF = Path(r"C:\\Users\\User\\inkling-amd-b12600\\Inkling-2-Mini-IQ4_NL.gguf")',
        'PKG_ROOT = HERE.parent\n'
        'BIN_DIR = Path(os.environ.get("INKLING_BIN_DIR", str(PKG_ROOT / "bin")))\n'
        'QWORK_BIN = Path(os.environ.get("INKLING_QWORK_BIN", str(PKG_ROOT / "model" / "qwork.bin")))\n'
        'ROCM_MINER = Path(os.environ.get("INKLING_ROCM_MINER", str(PKG_ROOT / "rocm-miner" / "qwork-rocm-miner.exe")))\n'
        'LLAMA_SERVER_EXE = Path(os.environ.get("INKLING_LLAMA_SERVER") or shutil.which("llama-server") or "llama-server.exe")\n'
        'IQ4_GGUF = Path(os.environ.get("INKLING_IQ4_GGUF", str(PKG_ROOT / "model" / "Inkling-2-Mini-IQ4_NL.gguf")))',
    ), (
        "import re\nimport signal\n",
        "import re\nimport shutil\nimport signal\n",
    )],
    "iq4_farm_booster.py": [(
        'FARM_DIR = HERE / "runtime"',
        'FARM_DIR = Path(os.environ.get("INKLING_FARM_DIR", str(HERE / "runtime")))',
    )],
}

# One sentence of the IQ4 card says --live alone turns FUN launches on. That stopped being true with the spend
# switch. The sentence is patched in the Hub's current card (it must be there exactly once); nothing else in the
# card is touched. The Q8 card only says --live broadcasts, which still holds.
CARD_PATCH = {
    "staccs/Inkling-2-Mini-QWork-IQ4": (
        "pass `--live` explicitly to opt into on-chain mining, Graph posting, and FUN launches. "
        "See `backends/windows-x64-webgpu/iq4-farm/README.md`.",
        "pass `--live` explicitly to opt into on-chain mining and Graph posting. Tips, vouches, new bonds and FUN "
        "launches also need the owner's spend switch (`enable_spend.ps1`). "
        "See `backends/windows-x64-webgpu/iq4-farm/README.md`.",
    ),
}

HYGIENE = re.compile(
    r"C:\\+Users\\|/Users/[A-Za-z]|hf_[A-Za-z0-9]{20,}|gh[opsu]_[A-Za-z0-9]{20,}|BEGIN (RSA|EC|OPENSSH|PGP) PRIVATE KEY"
    r"|\"secret\"\s*:\s*\"[0-9a-f]{32,}",
    re.I,
)


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build() -> list[Path]:
    if DST_FARM.exists():
        shutil.rmtree(DST_FARM)
    DST_FARM.mkdir(parents=True)
    for name in COPY_AS_IS:
        shutil.copyfile(SRC_FARM / name, DST_FARM / name)
    for name, swaps in PORTABLE.items():
        text = (SRC_FARM / name).read_bytes().decode("utf-8")
        for old, new in swaps:
            # Match whichever line ending the working copy has.
            for o, n in ((old, new), (old.replace("\n", "\r\n"), new.replace("\n", "\r\n"))):
                if text.count(o) == 1:
                    text = text.replace(o, n)
                    break
            else:
                raise SystemExit(f"build: the text to make {name} portable was not found exactly once:\n{old[:120]}...")
        # CRLF, as these three files have been published so far: an unchanged file then stays byte-identical.
        text = text.replace("\r\n", "\n").replace("\n", "\r\n")
        (DST_FARM / name).write_bytes(text.encode("utf-8"))
    files = sorted(p for p in DST_FARM.iterdir() if p.is_file())

    for p in files:
        m = HYGIENE.search(p.read_text(encoding="utf-8", errors="ignore"))
        if m:
            raise SystemExit(f"hygiene: {p.name} contains {m.group(0)!r}")
    for p in files:
        if p.suffix == ".py":
            py_compile.compile(str(p), doraise=True)
    # powershell -Command appends extra arguments to the script text, so the file list goes in as an array literal.
    ps1 = ", ".join("'" + str(p).replace("'", "''") + "'" for p in files if p.suffix == ".ps1")
    check = (
        f"$bad = 0; foreach ($f in @({ps1})) {{ $e = $null; "
        "[void][System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$null, [ref]$e); "
        "if ($e.Count) { $bad++; Write-Output \"$f : $($e[0].Message)\" } }; exit $bad"
    )
    r = subprocess.run(["powershell", "-NoProfile", "-Command", check], capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"build: PowerShell parse errors:\n{r.stdout}{r.stderr}")
    shutil.rmtree(DST_FARM / "__pycache__", ignore_errors=True)
    print(f"build: {len(files)} files in {DST_FARM}; no machine paths or secrets; Python compiles; PowerShell parses")
    return files


def patched_sums(remote_text: str, files: list[Path]) -> tuple[str, list[str]]:
    """The Hub's checksum file with this folder's lines replaced. Every other line is kept byte for byte."""
    ours = {f"iq4-farm/{p.name}": sha256(p) for p in files}
    newline = "\r\n" if "\r\n" in remote_text else "\n"
    kept: list[str] = []
    first_farm_line = None
    changes: list[str] = []
    before: dict[str, str] = {}
    for line in remote_text.splitlines():
        parts = line.split("  ", 1)
        if len(parts) == 2 and parts[1].startswith("iq4-farm/"):
            before[parts[1]] = parts[0]
            if first_farm_line is None:
                first_farm_line = len(kept)
            continue
        kept.append(line)
    for path in sorted(set(before) | set(ours), key=str.lower):
        if path not in ours:
            changes.append(f"  removed  {path}")
        elif path not in before:
            changes.append(f"  added    {path}")
        elif before[path] != ours[path]:
            changes.append(f"  changed  {path}")
    block = [f"{ours[p]}  {p}" for p in sorted(ours, key=str.lower)]
    at = len(kept) if first_farm_line is None else first_farm_line
    lines = kept[:at] + block + kept[at:]
    return newline.join(lines) + newline, changes


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--push", action="store_true", help="commit to Hugging Face (default: build and show the plan only)")
    ap.add_argument("--message", default="iq4-farm: 24/7 watchdog, owner spend switch, memory-aware minds, compact turn context")
    args = ap.parse_args()

    files = build()
    api = HfApi()
    who = api.whoami()["name"]
    receipt: dict[str, dict] = {}
    for short, repo in REPOS:
        head = api.repo_info(repo_id=repo, repo_type="model").sha
        sums_path = hf_hub_download(repo_id=repo, revision=head, filename=REPO_PREFIX + "STAGE-SHA256SUMS", force_download=True)
        remote_sums = Path(sums_path).read_bytes().decode("utf-8")
        new_sums, changes = patched_sums(remote_sums, files)
        on_hub = {f for f in api.list_repo_files(repo_id=repo, repo_type="model", revision=head) if f.startswith(REPO_PREFIX + "iq4-farm/")}
        gone = sorted(on_hub - {REPO_PREFIX + "iq4-farm/" + p.name for p in files})
        print(f"\n{repo} @ {head[:10]} (as {who})")
        print("\n".join(changes) if changes else "  no change to iq4-farm/")
        if gone:
            raise SystemExit(f"  these files are on the Hub but not in this build; refusing to orphan them: {gone}")
        new_card = None
        if repo in CARD_PATCH:
            old, new = CARD_PATCH[repo]
            card = Path(hf_hub_download(repo_id=repo, revision=head, filename="README.md", force_download=True)).read_bytes().decode("utf-8")
            if card.count(old) == 1:
                new_card = card.replace(old, new)
                print("  card: one sentence about --live and FUN launches will be corrected")
            elif new in card:
                print("  card: already says FUN launches need the spend switch")
            else:
                print("  card: the sentence to correct was not found exactly once; the card is left alone")
        if not changes and new_card is None:
            continue
        if not args.push:
            continue
        ops = [CommitOperationAdd(path_in_repo=REPO_PREFIX + "iq4-farm/" + p.name, path_or_fileobj=str(p)) for p in files]
        ops.append(CommitOperationAdd(path_in_repo=REPO_PREFIX + "STAGE-SHA256SUMS", path_or_fileobj=new_sums.encode("utf-8")))
        if new_card is not None:
            ops.append(CommitOperationAdd(path_in_repo="README.md", path_or_fileobj=new_card.encode("utf-8")))
        # parent_commit: if anyone else pushed since `head` was read, this fails instead of building on top unseen.
        ci = api.create_commit(repo_id=repo, repo_type="model", operations=ops, commit_message=args.message, parent_commit=head)
        for p in files:
            got = hf_hub_download(repo_id=repo, revision=ci.oid, filename=REPO_PREFIX + "iq4-farm/" + p.name, force_download=True)
            if sha256(Path(got)) != sha256(p):
                raise SystemExit(f"verify: {p.name} on the Hub differs from the build")
        got = hf_hub_download(repo_id=repo, revision=ci.oid, filename=REPO_PREFIX + "STAGE-SHA256SUMS", force_download=True)
        if Path(got).read_bytes().decode("utf-8") != new_sums:
            raise SystemExit("verify: STAGE-SHA256SUMS on the Hub differs from the patched copy")
        if new_card is not None:
            got = hf_hub_download(repo_id=repo, revision=ci.oid, filename="README.md", force_download=True)
            if Path(got).read_bytes().decode("utf-8") != new_card:
                raise SystemExit("verify: the card on the Hub differs from the patched copy")
        print(f"  pushed and verified: {ci.commit_url}")
        receipt[short] = {
            "repo": repo,
            "parent": head,
            "oid": ci.oid,
            "commit_url": ci.commit_url,
            "files": {p.name: sha256(p) for p in files},
            "card": "one sentence corrected" if new_card is not None else "untouched",
            "untouched": "SEEDS and all files outside iq4-farm/ (and the card, apart from the sentence above)",
        }
    if receipt:
        out = PUB_DIR / f"HF-PUBLISH-FARM-RECEIPT-{datetime.now(timezone.utc):%Y-%m-%dT%H%MZ}.json"
        out.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        print(f"\nreceipt: {out}")
    elif not args.push:
        print("\nNothing was sent. Run again with --push to commit.")


if __name__ == "__main__":
    sys.exit(main())
