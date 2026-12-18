/* input_blob.S: embeds one slice input binary in .rodata (chip DROM) for single-trace ELFs. */
  .section .rodata
  .align 4
  .globl solana_input_bytes
  .globl solana_input_end
solana_input_bytes:
  .incbin INPUT_PATH
solana_input_end:
