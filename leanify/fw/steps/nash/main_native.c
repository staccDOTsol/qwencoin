/* main_native.c: Host CLI for nash_step (reads binary NASH packet from file or stdin). */
#include "nash.h"
#include <stdio.h>
#include <stdlib.h>

void nash_putc(int c) {
  putchar(c);
}

int main(int argc, char **argv) {
  if (argc != 2) {
    fprintf(stderr, "usage: %s INPUT.bin|-\n", argv[0]);
    return 2;
  }
  FILE *fp = (argv[1][0] == '-' && argv[1][1] == '\0') ? stdin : fopen(argv[1], "rb");
  if (!fp) {
    perror(argv[1]);
    return 2;
  }
  size_t cap = 65536u, len = 0u;
  uint8_t *buf = (uint8_t *)malloc(cap);
  if (!buf) {
    if (fp != stdin) fclose(fp);
    return 2;
  }
  for (;;) {
    if (len == cap) {
      cap *= 2u;
      uint8_t *nb = (uint8_t *)realloc(buf, cap);
      if (!nb) {
        free(buf);
        if (fp != stdin) fclose(fp);
        return 2;
      }
      buf = nb;
    }
    size_t got = fread(buf + len, 1u, cap - len, fp);
    len += got;
    if (got == 0u) break;
  }
  if (fp != stdin) fclose(fp);
  int rc = nash_run(buf, (uint32_t)len);
  free(buf);
  return rc;
}
