.section .rodata
.balign 4
.global nash_blob
.global nash_blob_end
nash_blob:
.incbin NASH_BLOB_PATH
nash_blob_end:
