/* lkb_blob.S: the LKB file as read-only data (the machine's DROM); LKB_PATH is given with -D.
 * Optional AUX_PATH links auxiliary input bytes (lk_aux .. lk_aux_end). */
    .section .rodata.lkb, "a"
    .balign 4
    .globl lk_lkb
    .globl lk_lkb_end
lk_lkb:
    .incbin LKB_PATH
    .balign 4
lk_lkb_end:

#ifdef AUX_PATH
    .section .rodata.aux, "a"
    .balign 4
    .globl lk_aux
    .globl lk_aux_end
lk_aux:
    .incbin AUX_PATH
lk_aux_end:
    .balign 4
#endif
