"""The Leanify chip: the resident kernel (leanify/fw) as firmware of the qwenputer RV32IM+Zba
machine compiled into stock Qwen3.5 layers, with 128 KB of RAM (vendor/qwenputer/NOTICE.md).

    from leanify import chip
    S, core, ref, elf, ir = chip.modules()   # the vendored chipformer, RAM set to RAM_WORDS
"""

from __future__ import annotations

import sys
from pathlib import Path

VENDOR = Path(__file__).resolve().parents[2] / "vendor" / "qwenputer"
RAM_WORDS = 1 << 15  # 128 KB: the kernel's working memory, its .data and its 16 KB stack


def modules():
    """(spec, core, ref, elf, ir) of the vendored chip compiler, with the RAM resized."""
    if str(VENDOR) not in sys.path:
        sys.path.insert(0, str(VENDOR))
    from chipformer.q35 import ir
    from chipformer.rv import core, elf, ref
    from chipformer.rv import spec as S

    if S.RAM_WORDS != RAM_WORDS:
        S.set_ram_words(RAM_WORDS)
    return S, core, ref, elf, ir
