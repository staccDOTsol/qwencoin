/* main_sbpf.c: freestanding RV32 / qemu / native driver for Slice 1 (sBPF V0 step). */
#include "sbpf_step.h"

static void run_one_sbpf(const uint8_t *buf, uint32_t len) {
  if (len != SBPF_INPUT_LEN) {
    sol_puts("sbpf: bad input len\n");
    return;
  }
  uint8_t digest[32];
  sol_sha256(buf, len, digest);
  sbpf_state_t st;
  sbpf_result_t res;
  sbpf_decode_state(buf, &st);
  sbpf_step(&st, &res);
  sbpf_emit_line(digest, &res);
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
    fprintf(stderr, "usage: sbpf_native [--one] FILE.bin\n");
    return 2;
  }
  FILE *f = fopen(path, "rb");
  if (!f) { perror("fopen"); return 2; }
  if (single) {
    uint8_t buf[SBPF_INPUT_LEN];
    if (fread(buf, 1, SBPF_INPUT_LEN, f) != SBPF_INPUT_LEN) {
      fprintf(stderr, "short read\n"); fclose(f); return 2;
    }
    run_one_sbpf(buf, SBPF_INPUT_LEN);
  } else {
    uint8_t hdr[4];
    if (fread(hdr, 1, 4, f) != 4) { fclose(f); return 2; }
    uint32_t count = sol_rd_u32_le(hdr);
    uint8_t buf[SBPF_INPUT_LEN];
    for (uint32_t i = 0; i < count; i++) {
      if (fread(hdr, 1, 4, f) != 4) { fclose(f); return 2; }
      uint32_t len = sol_rd_u32_le(hdr);
      if (len != SBPF_INPUT_LEN || fread(buf, 1, len, f) != len) { fclose(f); return 2; }
      run_one_sbpf(buf, len);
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
  uint8_t buf[SBPF_INPUT_LEN];
  for (uint32_t i = 0; i < count; i++) {
    if (sol_read_exact(hdr, 4u) != 0) return 2;
    uint32_t len = sol_rd_u32_le(hdr);
    if (len != SBPF_INPUT_LEN || sol_read_exact(buf, len) != 0) return 2;
    run_one_sbpf(buf, len);
  }
  sol_flush();
  return 0;
}
#else
extern const uint8_t solana_input_bytes[], solana_input_end[];
int main(void) {
  uint32_t len = (uint32_t)(solana_input_end - solana_input_bytes);
  run_one_sbpf(solana_input_bytes, len);
  sol_flush();
  return 0;
}
#endif
