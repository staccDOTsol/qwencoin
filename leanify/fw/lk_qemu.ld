/* The same program at addresses qemu-riscv32 (user mode) maps. The stack is a section of the
   machine's size after .bss (crt0 sets sp to its top), so a run under qemu uses the stack as the
   machine does; lk_rom.ld checks that .bss and the stack fit the machine's 128 KB of RAM. */
ENTRY(_start)
STACK_SIZE = 0x4000;
SECTIONS
{
  . = 0x100000;
  .text : { *(.text.init) *(.text .text.*) }
  . = 0x180000;
  .rodata : { *(.rodata .rodata.* .srodata .srodata.*) }
  . = 0x200100;
  .data : { *(.data .data.* .sdata .sdata.*) }
  .bss : {
    *(.bss .bss.* .sbss .sbss.*) *(COMMON)
    . = ALIGN(16);
    __bss_end = .;
  }
  .stack (NOLOAD) : { . = ALIGN(16); . = . + STACK_SIZE; __stack_top = .; }
  /DISCARD/ : { *(.eh_frame .eh_frame_hdr .comment .riscv.attributes) }
}
