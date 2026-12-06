# Vendored: the qwenputer RV32 chip compiler

These files are a subset of [divagr18/qwenputer](https://github.com/divagr18/qwenputer), by
Divyansh Agrawal, MIT license (`LICENSE` in this folder). They come from commit `0cab570`,
directory `experimental/riscv/chipformer`. Leanify uses them to compile its resident Lean kernel
(`leanify/fw`) into the RV32IM+Zba machine that runs inside stock Qwen3.5 layers.

Only the modules required for the RV32 chip build, its reference machine, the IR evaluator,
the HF emitter, standalone/merged Qwen3.5 execution, and the rv1 merge/bridge/mute layout
are copied:

- `dsl/graph.py`
- `q35/ir.py`, `q35/prims.py`, `q35/emit.py`, `q35/tiny.py`, `q35/merge.py`, `q35/mute.py`,
  and `q35/bridge.py` (upstream CHIP-8 bridge reference; RV32 uses `rv/bridge.py`)
- `rv/spec.py`, `rv/ref.py`, `rv/asm.py`, `rv/elf.py`, `rv/core.py`, `rv/tiny.py`,
  `rv/firmware.py`, `rv/fastexec.py`, `rv/hf.py`, `rv/merge.py`, `rv/bridge.py`,
  and `rv/chat.py`

All RV32 runtime, emitter, and rv1 merge modules (`chipformer.rv.{hf,merge,bridge,chat,tiny,firmware}`
and `chipformer.q35.{emit,merge,mute}`) import cleanly under `leanify.chip.modules()`.

## Local change

`leanify-ram.patch` is the whole change: the RAM size becomes a parameter.

- `spec.set_ram_words(words)` resizes the RAM before a circuit or a Machine is built. It takes a
  power of two from 2^13 words (32 KB, the default) up to the DROM base, 2^15 words (128 KB).
- `core.build` derives the in-RAM address test from the RAM size. It used to be fixed at 32 KB.
- `core.build` refuses the P3 text buffer when the RAM covers `TEXT_ADDR`.

The RAM heads already followed `RAM_WORDS` at 16 per sublayer. The Leanify chip uses 2^15 words:
128 RAM heads in 8 sublayers, 17 layers in all, against 11 for the 32 KB machine.
