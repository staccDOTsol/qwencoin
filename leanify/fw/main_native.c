/* main_native.c: run the resident kernel on a host.
 *
 *   lk FILE.lkb [--trust-prims] [--quiet] [--pins] [--first N] [--count N] [--fuel N]
 *               [--mem-mb N | --mem-kb N] [--cache-bits N] [--hc-bits N] [--memo-bits N]
 *               [--canonical | --search | --tactic | --elab | --select | --env-check]
 *               [--aux FILE | --spec STRING]
 *
 * Uses mmap (on POSIX) to share read-only LKB pages across parallel processes.
 * Prints one verdict line per declaration record and a summary line in default mode; exit status
 * is 0 on accept/success, 1 on reject/exhausted/mismatch, 2 on malformed LKB or usage error. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#if !defined(_WIN32)
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "lk.h"

static char obuf[1 << 16];
void lk_putc(int c) { putchar(c); }

static uint8_t *read_aux_file(const char *p, uint32_t *out_len) {
  FILE *f = fopen(p, "rb");
  if (!f) {
    perror(p);
    return 0;
  }
  fseek(f, 0, SEEK_END);
  long n = ftell(f);
  fseek(f, 0, SEEK_SET);
  if (n < 0 || n > 64 * 1024 * 1024) {
    fclose(f);
    return 0;
  }
  uint8_t *buf = malloc((size_t)n + 1);
  if (!buf || (n > 0 && fread(buf, 1, (size_t)n, f) != (size_t)n)) {
    free(buf);
    fclose(f);
    return 0;
  }
  buf[n] = 0;
  fclose(f);
  *out_len = (uint32_t)n;
  return buf;
}

int main(int argc, char **argv) {
  const char *path = 0;
  const char *aux_path = 0;
  const char *spec_str = 0;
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
    else if (!strcmp(a, "--canonical"))
      c.mode = LKM_CANONICAL;
    else if (!strcmp(a, "--search"))
      c.mode = LKM_SEARCH;
    else if (!strcmp(a, "--tactic"))
      c.mode = LKM_TACTIC;
    else if (!strcmp(a, "--elab"))
      c.mode = LKM_ELAB;
    else if (!strcmp(a, "--select"))
      c.mode = LKM_SELECT;
    else if (!strcmp(a, "--env-check"))
      c.mode = LKM_ENV_CHECK;
    else if (!strcmp(a, "--aux") && i + 1 < argc)
      aux_path = argv[++i];
    else if (!strcmp(a, "--spec") && i + 1 < argc)
      spec_str = argv[++i];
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
      fprintf(stderr, "usage: lk FILE.lkb [--trust-prims] [--quiet] [--pins] [--first N] [--count N] [--fuel N] [--mem-mb N] [--canonical|--search|--tactic|--elab|--select|--env-check] [--aux FILE|--spec STR]\n");
      return 2;
    }
  }
  if (!path) {
    fprintf(stderr, "usage: lk FILE.lkb [options]\n");
    return 2;
  }
  setvbuf(stdout, obuf, _IOFBF, sizeof obuf);

  const uint32_t *lkb = 0;
  size_t lkb_bytes = 0;
  int used_mmap = 0;
#if !defined(_WIN32)
  int fd = open(path, O_RDONLY);
  if (fd < 0) {
    perror(path);
    return 2;
  }
  struct stat st;
  if (fstat(fd, &st) != 0 || st.st_size < 64 || (st.st_size % 4) != 0) {
    fprintf(stderr, "%s: not an LKB file\n", path);
    close(fd);
    return 2;
  }
  lkb_bytes = (size_t)st.st_size;
  void *mp = mmap(0, lkb_bytes, PROT_READ, MAP_PRIVATE, fd, 0);
  close(fd);
  if (mp == MAP_FAILED) {
    perror("mmap");
    return 2;
  }
  lkb = (const uint32_t *)mp;
  used_mmap = 1;
#else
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
    fclose(f);
    return 2;
  }
  lkb_bytes = (size_t)n;
  uint32_t *lkb_buf = malloc(lkb_bytes);
  if (!lkb_buf || fread(lkb_buf, 1, lkb_bytes, f) != lkb_bytes) {
    fprintf(stderr, "%s: read failed\n", path);
    free(lkb_buf);
    fclose(f);
    return 2;
  }
  fclose(f);
  lkb = lkb_buf;
#endif

  uint8_t *aux_buf = 0;
  if (aux_path) {
    aux_buf = read_aux_file(aux_path, &c.aux_len);
    if (!aux_buf) {
#if !defined(_WIN32)
      if (used_mmap) munmap((void *)lkb, lkb_bytes);
#endif
      return 2;
    }
    c.aux = aux_buf;
  } else if (spec_str) {
    c.aux = (const uint8_t *)spec_str;
    c.aux_len = (uint32_t)strlen(spec_str);
  }

  if (mem_kb > 8000ull * 1024) mem_kb = 8000ull * 1024;
  c.lkb = lkb;
  c.lkb_words = (uint32_t)(lkb_bytes / 4);
  c.mem_words = (uint32_t)(mem_kb * 1024 / 4);
  if (c.mem_words >= 0x80000000u) c.mem_words = 0x7FFFFFFFu;
  c.mem = malloc((size_t)c.mem_words * 4);
  if (!c.mem) {
    fprintf(stderr, "cannot allocate %llu KB\n", mem_kb);
    free(aux_buf);
#if !defined(_WIN32)
    if (used_mmap) munmap((void *)lkb, lkb_bytes);
#endif
    return 2;
  }
  clock_t t0 = clock();
  int r = lk_run(&c);
  fflush(stdout);
  fprintf(stderr, "lk: %.3fs\n", (double)(clock() - t0) / CLOCKS_PER_SEC);
  free(c.mem);
  free(aux_buf);
#if !defined(_WIN32)
  if (used_mmap) munmap((void *)lkb, lkb_bytes);
#else
  (void)used_mmap;
  free((void *)lkb);
#endif
  return r < 0 ? 2 : r > 0 ? 1 : 0;
}
