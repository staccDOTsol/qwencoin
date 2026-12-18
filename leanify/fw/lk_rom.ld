/* The leanify chip's address map: the qwenputer RV32 map with 128 KB of RAM (RAM_WORDS = 2^15).
   RAM at 0 (data and bss from 0x100, the stack at the top, below 0x20000), read-only data in the
   DROM at 0x20000 (128 KB), code in the ROM at 0x40000 (256 KB). */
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
  .rodata : { *(.rodata .rodata.* .srodata .srodata.*) } > DROM
  .data : { *(.data .data.* .sdata .sdata.*) } > RAM
  .bss : {
    *(.bss .bss.* .sbss .sbss.*) *(COMMON)
    . = ALIGN(16);
    __bss_end = .;
  } > RAM
  /DISCARD/ : { *(.eh_frame .eh_frame_hdr .comment .riscv.attributes) }
  __stack_top = 0x20000;
  ASSERT(__bss_end <= __stack_top - STACK_SIZE, "bss runs into the stack")
}
