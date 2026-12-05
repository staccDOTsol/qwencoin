# Vendored: the qwenputer RV32 chip compiler

These files are a subset of [divagr18/qwenputer](https://github.com/divagr18/qwenputer), by
Divyansh Agrawal, MIT license (`LICENSE` in this folder). They come from commit `0cab570`,
directory `experimental/riscv/chipformer`. Leanify uses them to compile its resident Lean kernel
(`leanify/fw`) into the RV32IM+Zba machine that runs inside stock Qwen3.5 layers.

Only the modules the chip build, its reference machine, the IR evaluator and the HF emitter
import are copied:

- `dsl/graph.py`
- `q35/ir.py`, `q35/prims.py`, `q35/emit.py` and `q35/tiny.py`
- `rv/spec.py`, `rv/ref.py`, `rv/asm.py`, `rv/elf.py`, `rv/core.py`, `rv/tiny.py`,
  `rv/firmware.py` and `rv/fastexec.py`

## Local change

`leanify-ram.patch` is the whole change: the RAM size becomes a parameter.

- `spec.set_ram_words(words)` resizes the RAM before a circuit or a Machine is built. It takes a
  power of two from 2^13 words (32 KB, the default) up to the DROM base, 2^15 words (128 KB).
- `core.build` derives the in-RAM address test from the RAM size. It used to be fixed at 32 KB.
- `core.build` refuses the P3 text buffer when the RAM covers `TEXT_ADDR`.

The RAM heads already followed `RAM_WORDS` at 16 per sublayer. The Leanify chip uses 2^15 words:
128 RAM heads in 8 sublayers, 17 layers in all, against 11 for the 32 KB machine.
