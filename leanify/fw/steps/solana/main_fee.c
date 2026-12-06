/* main_fee.c: freestanding RV32 / qemu / native driver for Slice 2 (Agave fee function). */
#include "fee_step.h"

static void run_one_fee(const uint8_t *buf, uint32_t len) {
  if (len != FEE_INPUT_LEN) {
    sol_puts("fee: bad input len\n");
    return;
  }
  uint8_t digest[32];
  sol_sha256(buf, len, digest);
  fee_input_t in;
  fee_output_t out;
  fee_decode_input(buf, &in);
  fee_step(&in, &out);
  fee_emit_line(digest, &out);
}

#ifdef NATIVE
int main(int argc, char **argv) {
  int single = 0;
  const char *path = NULL;
  if (argc == 2) {
    path = argv[1];
  } else if (argc == 3 && strcmp(argv[1], "--one") == 0) {
    single = 1;
    path = argv[2];
  } else {
    fprintf(stderr, "usage: fee_native [--one] FILE.bin\n");
    return 2;
  }
  FILE *f = fopen(path, "rb");
  if (!f) { perror("fopen"); return 2; }
  if (single) {
    uint8_t buf[FEE_INPUT_LEN];
    if (fread(buf, 1, FEE_INPUT_LEN, f) != FEE_INPUT_LEN) {
      fprintf(stderr, "short read\n"); fclose(f); return 2;
    }
    run_one_fee(buf, FEE_INPUT_LEN);
  } else {
    uint8_t hdr[4];
    if (fread(hdr, 1, 4, f) != 4) { fclose(f); return 2; }
    uint32_t count = sol_rd_u32_le(hdr);
    uint8_t buf[FEE_INPUT_LEN];
    for (uint32_t i = 0; i < count; i++) {
      if (fread(hdr, 1, 4, f) != 4) { fclose(f); return 2; }
      uint32_t len = sol_rd_u32_le(hdr);
      if (len != FEE_INPUT_LEN || fread(buf, 1, len, f) != len) { fclose(f); return 2; }
      run_one_fee(buf, len);
    }
  }
  fclose(f);
  sol_flush();
  return 0;
}
#elif defined(QEMU_BATCH)
int main(void) {
  uint8_t hdr[4];
  if (sol_read_exact(hdr, 4u) != 0) return 2;
  uint32_t count = sol_rd_u32_le(hdr);
  uint8_t buf[FEE_INPUT_LEN];
  for (uint32_t i = 0; i < count; i++) {
    if (sol_read_exact(hdr, 4u) != 0) return 2;
    uint32_t len = sol_rd_u32_le(hdr);
    if (len != FEE_INPUT_LEN || sol_read_exact(buf, len) != 0) return 2;
    run_one_fee(buf, len);
  }
  sol_flush();
  return 0;
}
#else
extern const uint8_t solana_input_bytes[], solana_input_end[];
int main(void) {
  uint32_t len = (uint32_t)(solana_input_end - solana_input_bytes);
  run_one_fee(solana_input_bytes, len);
  sol_flush();
  return 0;
}
#endif
