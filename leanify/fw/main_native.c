/* main_native.c: run the resident kernel on a host.
 *
 *   lk FILE.lkb [--trust-prims] [--quiet] [--pins] [--first N] [--count N] [--fuel N]
 *               [--mem-mb N | --mem-kb N] [--cache-bits N] [--hc-bits N] [--memo-bits N]
 *
 * Prints one verdict line per declaration record and a summary line; the exit status is 0 when
 * nothing was rejected, 1 when something was, 2 on a malformed LKB or a usage error. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "lk.h"

static char obuf[1 << 16];
void lk_putc(int c) { putchar(c); }

int main(int argc, char **argv) {
  const char *path = 0;
  lk_config c;
  memset(&c, 0, sizeof c);
  unsigned long long mem_kb = 1024 * 1024;
  c.cache_bits = 16;
  c.hc_bits = 18;
  c.memo_bits = 16;
  for (int i = 1; i < argc; i++) {
    const char *a = argv[i];
    if (!strcmp(a, "--trust-prims"))
      c.flags |= LKF_TRUST_PRIMS;
    else if (!strcmp(a, "--quiet"))
      c.flags |= LKF_QUIET;
    else if (!strcmp(a, "--pins"))
      c.flags |= LKF_PRINT_PINS;
    else if (!strcmp(a, "--first") && i + 1 < argc)
      c.first = (uint32_t)strtoul(argv[++i], 0, 10);
    else if (!strcmp(a, "--count") && i + 1 < argc)
      c.count = (uint32_t)strtoul(argv[++i], 0, 10);
    else if (!strcmp(a, "--fuel") && i + 1 < argc)
      c.fuel = strtoull(argv[++i], 0, 10);
    else if (!strcmp(a, "--mem-mb") && i + 1 < argc)
      mem_kb = 1024 * strtoull(argv[++i], 0, 10);
    else if (!strcmp(a, "--mem-kb") && i + 1 < argc)
      mem_kb = strtoull(argv[++i], 0, 10);
    else if (!strcmp(a, "--cache-bits") && i + 1 < argc)
      c.cache_bits = (uint32_t)strtoul(argv[++i], 0, 10);
    else if (!strcmp(a, "--hc-bits") && i + 1 < argc)
      c.hc_bits = (uint32_t)strtoul(argv[++i], 0, 10);
    else if (!strcmp(a, "--memo-bits") && i + 1 < argc)
      c.memo_bits = (uint32_t)strtoul(argv[++i], 0, 10);
    else if (a[0] != '-' && !path)
      path = a;
    else {
      fprintf(stderr, "usage: lk FILE.lkb [--trust-prims] [--quiet] [--pins] [--first N] [--count N] [--fuel N] [--mem-mb N]\n");
      return 2;
    }
  }
  if (!path) {
    fprintf(stderr, "usage: lk FILE.lkb [options]\n");
    return 2;
  }
  setvbuf(stdout, obuf, _IOFBF, sizeof obuf);
  FILE *f = fopen(path, "rb");
  if (!f) {
    perror(path);
    return 2;
  }
  fseek(f, 0, SEEK_END);
  long n = ftell(f);
  fseek(f, 0, SEEK_SET);
  if (n < 64 || n % 4) {
    fprintf(stderr, "%s: not an LKB file\n", path);
    return 2;
  }
  uint32_t *lkb = malloc((size_t)n);
  if (!lkb || fread(lkb, 1, (size_t)n, f) != (size_t)n) {
    fprintf(stderr, "%s: read failed\n", path);
    return 2;
  }
  fclose(f);
  if (mem_kb > 8000ull * 1024) mem_kb = 8000ull * 1024;
  c.lkb = lkb;
  c.lkb_words = (uint32_t)(n / 4);
  c.mem_words = (uint32_t)(mem_kb * 1024 / 4);
  if (c.mem_words >= 0x80000000u) c.mem_words = 0x7FFFFFFFu;
  c.mem = malloc((size_t)c.mem_words * 4);
  if (!c.mem) {
    fprintf(stderr, "cannot allocate %llu KB\n", mem_kb);
    return 2;
  }
  clock_t t0 = clock();
  int r = lk_run(&c);
  fflush(stdout);
  fprintf(stderr, "lk: %.3fs\n", (double)(clock() - t0) / CLOCKS_PER_SEC);
  return r < 0 ? 2 : r > 0 ? 1 : 0;
}
