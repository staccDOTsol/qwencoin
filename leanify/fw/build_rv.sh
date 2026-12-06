#!/bin/bash
# Build the resident kernel as RV32IM+Zba firmware for one LKB (run in WSL or Linux):
#   build_rv.sh FILE.lkb OUT_PREFIX [extra -D flags...]
#   build_rv.sh --dynamic OUT_PREFIX [extra -D flags...]
# writes OUT_PREFIX.elf (the leanify chip's map: lk_rom.ld) and OUT_PREFIX.qemu.elf (the same
# program for qemu-riscv32: lk_qemu.ld). With --dynamic, builds with -DLK_DROM_DYNAMIC placing
# firmware .rodata in RAM so the entire 128 KB DROM at 0x20000 is exclusively for dynamic input
# ([word_count, words...] or [LKDM, mode, flags, fuel, lkb_words, aux_len, lkb..., aux...]).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
GCC=${RV_GCC:-riscv64-unknown-elf-gcc}
MARCH=rv32im_zba
LIBGCC=$($GCC -march=rv32im -mabi=ilp32 -print-libgcc-file-name)
FLAGS=(-march=$MARCH -mabi=ilp32 -O2 -std=gnu11 -ffreestanding -fno-builtin -fno-tree-loop-distribute-patterns
       -fno-asynchronous-unwind-tables -fno-unwind-tables -Wall -Wextra -Wno-unused-function
       -nostdlib -nostartfiles -static)

if [ "$1" = "--dynamic" ]; then
  OUT=$2
  shift 2
  # Reserve space in RAM for firmware .rodata so DROM (0x20000..0x40000) stays 100% free for dynamic LKB.
  CFG=(-DLK_DROM_DYNAMIC -DLK_MEM_WORDS=20480u -DAUXN=64u -DUNDO_CAP=512u -DMAXT=16u -DMAXC=64u -DMAXIX=64u
       -DLK_CACHE_BITS=6u -DLK_HC_BITS=9u -DLK_MEMO_BITS=6u "$@")
  DYN_LD=$(mktemp /tmp/lk_rom_dyn.XXXXXX.ld)
  trap 'rm -f "$DYN_LD"' EXIT
  cat > "$DYN_LD" << 'EOF'
ENTRY(_start)
STACK_SIZE = 0x4000;
MEMORY
{
  RAM (rw) : ORIGIN = 0x100, LENGTH = 0x20000 - 0x100
  DROM (r) : ORIGIN = 0x20000, LENGTH = 128K
  ROM (rx) : ORIGIN = 0x40000, LENGTH = 256K
}
SECTIONS
{
  .text : { *(.text.init) *(.text .text.*) } > ROM
  .data : { *(.rodata .rodata.* .srodata .srodata.*) *(.data .data.* .sdata .sdata.*) } > RAM
  .bss : {
    *(.bss .bss.* .sbss .sbss.*) *(COMMON)
    . = ALIGN(16);
    __bss_end = .;
  } > RAM
  /DISCARD/ : { *(.eh_frame .eh_frame_hdr .comment .riscv.attributes) }
  __stack_top = 0x20000;
  ASSERT(__bss_end <= __stack_top - STACK_SIZE, "data+bss runs into the stack")
}
EOF
  $GCC "${FLAGS[@]}" "${CFG[@]}" -T"$DYN_LD" -o "$OUT.elf" "$HERE/main_rv.c" "$HERE/lk.c" "$LIBGCC"
  riscv64-unknown-elf-size "$OUT.elf"
  exit 0
fi

LKB=$(readlink -f "$1")
OUT=$2
shift 2
CFG=(-DLK_MEM_WORDS=24576u -DAUXN=64u -DUNDO_CAP=512u -DMAXT=16u -DMAXC=64u -DMAXIX=64u
     -DLK_CACHE_BITS=6u -DLK_HC_BITS=9u -DLK_MEMO_BITS=6u "$@")
for map in rom qemu; do
  sfx=$([ $map = rom ] && echo "" || echo ".qemu")
  def=$([ $map = rom ] && echo "" || echo "-DQEMU")
  $GCC "${FLAGS[@]}" "${CFG[@]}" $def -DLKB_PATH="\"$LKB\"" -T"$HERE/lk_$map.ld" \
    -o "$OUT$sfx.elf" "$HERE/main_rv.c" "$HERE/lk.c" "$HERE/lkb_blob.S" "$LIBGCC"
done
riscv64-unknown-elf-size "$OUT.elf"
