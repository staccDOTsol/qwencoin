/* main_lamport.c: freestanding RV32 / qemu / native driver for Slice 3 (lamport conservation). */
#include "lamport_step.h"

#if defined(NATIVE) || defined(QEMU_BATCH)
static uint8_t lamport_buf[LAMPORT_MAX_INPUT_LEN];
#endif

static void run_one_lamport(const uint8_t *buf, uint32_t len) {
  uint8_t digest[32];
  sol_sha256(buf, len, digest);
  lamport_result_t res;
  if (lamport_step_bytes(buf, len, &res) != 0) {
    sol_puts("lamport: bad input\n");
    return;
  }
  lamport_emit_line(digest, &res);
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
    fprintf(stderr, "usage: lamport_native [--one] FILE.bin\n");
    return 2;
  }
  FILE *f = fopen(path, "rb");
  if (!f) { perror("fopen"); return 2; }
  if (single) {
    size_t len = fread(lamport_buf, 1, sizeof(lamport_buf), f);
    run_one_lamport(lamport_buf, (uint32_t)len);
  } else {
    uint8_t hdr[4];
    if (fread(hdr, 1, 4, f) != 4) { fclose(f); return 2; }
    uint32_t count = sol_rd_u32_le(hdr);
    for (uint32_t i = 0; i < count; i++) {
      if (fread(hdr, 1, 4, f) != 4) { fclose(f); return 2; }
      uint32_t len = sol_rd_u32_le(hdr);
      if (len > sizeof(lamport_buf) || fread(lamport_buf, 1, len, f) != len) {
        fclose(f); return 2;
      }
      run_one_lamport(lamport_buf, len);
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
  for (uint32_t i = 0; i < count; i++) {
    if (sol_read_exact(hdr, 4u) != 0) return 2;
    uint32_t len = sol_rd_u32_le(hdr);
    if (len > sizeof(lamport_buf) || sol_read_exact(lamport_buf, len) != 0) return 2;
    run_one_lamport(lamport_buf, len);
  }
  sol_flush();
  return 0;
}
#else
extern const uint8_t solana_input_bytes[], solana_input_end[];
int main(void) {
  uint32_t len = (uint32_t)(solana_input_end - solana_input_bytes);
  run_one_lamport(solana_input_bytes, len);
  sol_flush();
  return 0;
}
#endif
