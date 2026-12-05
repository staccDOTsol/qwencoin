#!/bin/bash
# Build the resident kernel as RV32IM+Zba firmware for one LKB (run in WSL or Linux):
#   build_rv.sh FILE.lkb OUT_PREFIX [extra -D flags...]
# writes OUT_PREFIX.elf (the leanify chip's map: lk_rom.ld) and OUT_PREFIX.qemu.elf (the same
# program for qemu-riscv32: lk_qemu.ld). The defaults are the chip's configuration: 96 KB of
# working memory, a 16 KB stack, and capacities for small files; pass -D to change them.
set -euo pipefail
LKB=$(readlink -f "$1")
OUT=$2
shift 2
HERE=$(cd "$(dirname "$0")" && pwd)
GCC=${RV_GCC:-riscv64-unknown-elf-gcc}
MARCH=rv32im_zba
LIBGCC=$($GCC -march=rv32im -mabi=ilp32 -print-libgcc-file-name)
CFG=(-DLK_MEM_WORDS=24576u -DAUXN=64u -DUNDO_CAP=512u -DMAXT=16u -DMAXC=64u -DMAXIX=64u
     -DLK_CACHE_BITS=6u -DLK_HC_BITS=9u -DLK_MEMO_BITS=6u "$@")
FLAGS=(-march=$MARCH -mabi=ilp32 -O2 -std=gnu11 -ffreestanding -fno-builtin -fno-tree-loop-distribute-patterns
       -fno-asynchronous-unwind-tables -fno-unwind-tables -Wall -Wextra -Wno-unused-function
       -nostdlib -nostartfiles -static)
for map in rom qemu; do
  sfx=$([ $map = rom ] && echo "" || echo ".qemu")
  def=$([ $map = rom ] && echo "" || echo "-DQEMU")
  $GCC "${FLAGS[@]}" "${CFG[@]}" $def -DLKB_PATH="\"$LKB\"" -T"$HERE/lk_$map.ld" \
    -o "$OUT$sfx.elf" "$HERE/main_rv.c" "$HERE/lk.c" "$HERE/lkb_blob.S" "$LIBGCC"
done
riscv64-unknown-elf-size "$OUT.elf"
