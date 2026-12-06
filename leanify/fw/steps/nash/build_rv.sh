#!/bin/bash
# Build freestanding RV32IM+Zba nash_step firmware:
#   Static mode:  build_rv.sh INPUT.bin OUT_PREFIX [extra -D flags...]
#   Dynamic mode: build_rv.sh --dynamic OUT_PREFIX [extra -D flags...]
# Writes OUT_PREFIX.elf (chip map: ../../lk_rom.ld) and OUT_PREFIX.qemu.elf (../../lk_qemu.ld).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
FW_DIR=$(cd "$HERE/../.." && pwd)
GCC=${RV_GCC:-riscv64-unknown-elf-gcc}
MARCH=rv32im_zba
LIBGCC=$($GCC -march=rv32im -mabi=ilp32 -print-libgcc-file-name)
FLAGS=(-march=$MARCH -mabi=ilp32 -O2 -std=gnu11 -ffreestanding -fno-builtin
       -fno-tree-loop-distribute-patterns -fno-asynchronous-unwind-tables
       -fno-unwind-tables -Wall -Wextra -Wno-unused-function
       -nostdlib -nostartfiles -static)

if [ "$1" = "--dynamic" ]; then
  OUT=$2
  shift 2
  $GCC "${FLAGS[@]}" -DNASH_DROM_DYNAMIC "$@" -T"$FW_DIR/lk_rom.ld" \
    -o "$OUT.elf" "$HERE/main_rv.c" "$HERE/nash.c" "$LIBGCC"
  riscv64-unknown-elf-size "$OUT.elf"
else
  BLOB=$(readlink -f "$1")
  OUT=$2
  shift 2
  for map in rom qemu; do
    sfx=$([ $map = rom ] && echo "" || echo ".qemu")
    def=$([ $map = rom ] && echo "" || echo "-DQEMU")
    $GCC "${FLAGS[@]}" "$@" $def -DNASH_BLOB_PATH="\"$BLOB\"" -T"$FW_DIR/lk_$map.ld" \
      -o "$OUT$sfx.elf" "$HERE/main_rv.c" "$HERE/nash.c" "$HERE/nash_blob.S" "$LIBGCC"
  done
  riscv64-unknown-elf-size "$OUT.elf"
fi
