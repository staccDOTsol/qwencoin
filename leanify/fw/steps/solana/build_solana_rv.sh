#!/bin/bash
# Build all three Solana pure-step firmwares (native, qemu batch, qemu single-trace, and chip RV32):
#   build_solana_rv.sh <VECTORS_DIR> <OUT_DIR>
# Reads <VECTORS_DIR>/{sbpf,fee,lamport}_trace.bin and writes binaries to <OUT_DIR>/.
set -euo pipefail
VDIR=$(readlink -f "$1")
ODIR=$2
mkdir -p "$ODIR"
HERE=$(cd "$(dirname "$0")" && pwd)
FW_ROOT=$(cd "$HERE/../.." && pwd)
RV_GCC=${RV_GCC:-riscv64-unknown-elf-gcc}
HOST_GCC=${HOST_GCC:-gcc}
MARCH=rv32im_zba
LIBGCC=$($RV_GCC -march=rv32im -mabi=ilp32 -print-libgcc-file-name)
RV_FLAGS=(-march=$MARCH -mabi=ilp32 -O2 -std=gnu11 -ffreestanding -fno-builtin
          -fno-tree-loop-distribute-patterns -fno-asynchronous-unwind-tables -fno-unwind-tables
          -Wall -Wextra -Werror -Wno-unused-function -nostdlib -nostartfiles -static)
HOST_FLAGS=(-O2 -std=gnu11 -Wall -Wextra -Werror -Wno-unused-function -DNATIVE)

for slice in sbpf fee lamport; do
  SRC="$HERE/main_${slice}.c"
  TRACE="$VDIR/${slice}_trace.bin"
  # 1. Native host C
  $HOST_GCC "${HOST_FLAGS[@]}" -o "$ODIR/${slice}_native" "$SRC"
  # 2. QEMU batch RV32 (reads vector stream on stdin, runs exact same pure step + SHA-256)
  $RV_GCC "${RV_FLAGS[@]}" -DQEMU_BATCH -T"$FW_ROOT/lk_qemu.ld" \
    -o "$ODIR/${slice}_batch.qemu.elf" "$SRC" "$LIBGCC"
  # 3. Single-trace chip ELF (lk_rom.ld) + QEMU mirror (lk_qemu.ld) with DROM-embedded input
  $RV_GCC "${RV_FLAGS[@]}" -DINPUT_PATH="\"$TRACE\"" -T"$FW_ROOT/lk_rom.ld" \
    -o "$ODIR/${slice}_trace.elf" "$SRC" "$HERE/input_blob.S" "$LIBGCC"
  $RV_GCC "${RV_FLAGS[@]}" -DQEMU -DINPUT_PATH="\"$TRACE\"" -T"$FW_ROOT/lk_qemu.ld" \
    -o "$ODIR/${slice}_trace.qemu.elf" "$SRC" "$HERE/input_blob.S" "$LIBGCC"
  echo "=== size: ${slice}_trace.elf ==="
  riscv64-unknown-elf-size "$ODIR/${slice}_trace.elf"
done
