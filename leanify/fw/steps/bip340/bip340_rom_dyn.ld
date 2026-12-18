/* bip340_rom_dyn.ld: chip address map for -DBIP340_DROM_DYNAMIC.
 *
 * Firmware .rodata is placed in RAM so the entire 128 KB DROM at 0x20000 is
 * unobstructed for host-injected per-call B340 input blobs.
 */
ENTRY(_start)
STACK_SIZE = 0x4000;
MEMORY
{
  RAM  (rw) : ORIGIN = 0x100,   LENGTH = 0x20000 - 0x100
  DROM (r)  : ORIGIN = 0x20000, LENGTH = 128K
  ROM  (rx) : ORIGIN = 0x40000, LENGTH = 256K
}
SECTIONS
{
  .text : { *(.text.init) *(.text .text.*) } > ROM
  .rodata : { *(.rodata .rodata.* .srodata .srodata.*) } > RAM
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
