/* bip340_blob.S: static B340 input blob linked into DROM (.rodata). */
    .section .rodata.bip340, "a"
    .balign 4
    .globl bip340_blob
    .globl bip340_blob_end
bip340_blob:
    .incbin BIP340_BLOB_PATH
bip340_blob_end:
    .balign 4
