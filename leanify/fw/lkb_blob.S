/* lkb_blob.S: the LKB file as read-only data (the machine's DROM); LKB_PATH is given with -D. */
    .section .rodata.lkb, "a"
    .balign 4
    .globl lk_lkb
    .globl lk_lkb_end
lk_lkb:
    .incbin LKB_PATH
    .balign 4
lk_lkb_end:
