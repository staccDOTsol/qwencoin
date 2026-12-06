#!/bin/bash
# Build BIP340 Schnorr verify firmware for RV32IM+Zba (chip + qemu) or dynamic DROM:
#   build_rv.sh INPUT.bin OUT_PREFIX [extra -D...]
#   build_rv.sh --dynamic OUT_PREFIX [extra -D...]
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
FW_DIR=$(cd "$HERE/../.." && pwd)
GCC=${RV_GCC:-riscv64-unknown-elf-gcc}
MARCH=rv32im_zba
LIBGCC=$($GCC -march=rv32im -mabi=ilp32 -print-libgcc-file-name)
FLAGS=(-march=$MARCH -mabi=ilp32 -O2 -std=gnu11 -ffreestanding -fno-builtin
       -fno-tree-loop-distribute-patterns -fno-asynchronous-unwind-tables -fno-unwind-tables
       -Wall -Wextra -Wno-unused-function -nostdlib -nostartfiles -static)

if [ "${1:-}" = "--dynamic" ]; then
  OUT=$2
  shift 2
  $GCC "${FLAGS[@]}" -DBIP340_DROM_DYNAMIC "$@" -T"$HERE/bip340_rom_dyn.ld" \
    -o "$OUT.elf" "$HERE/main_rv.c" "$HERE/bip340.c" "$LIBGCC"
  riscv64-unknown-elf-size "$OUT.elf"
  exit 0
fi

BLOB=$(readlink -f "$1")
OUT=$2
shift 2
for map in rom qemu; do
  sfx=$([ "$map" = rom ] && echo "" || echo ".qemu")
  def=$([ "$map" = rom ] && echo "" || echo "-DQEMU")
  $GCC "${FLAGS[@]}" "$@" $def -DBIP340_BLOB_PATH="\"$BLOB\"" -T"$FW_DIR/lk_$map.ld" \
    -o "$OUT$sfx.elf" "$HERE/main_rv.c" "$HERE/bip340.c" "$HERE/bip340_blob.S" "$LIBGCC"
done
riscv64-unknown-elf-size "$OUT.elf"
