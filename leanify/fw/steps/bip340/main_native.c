/* main_native.c: host CLI for BIP340 Schnorr verification.
 *
 * Modes:
 *   bip340_native FILE.bin                verify a B340 binary blob (byte-identical to RV32)
 *   bip340_native --hex PK SIG MSG        verify hex-encoded pk(64), sig(128), msg(2*N)
 *   bip340_native --batch FILE.txt        verify lines "<pk_hex> <sig_hex> <msg_hex>" -> "0|1 <reason>"
 */
#include "bip340.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void host_putc(int c) { putchar(c); }

static int hex_val(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static int parse_hex(const char *s, uint8_t *out, size_t max_len, size_t *out_len) {
  if (strcmp(s, "-") == 0) {
    *out_len = 0;
    return 0;
  }
  size_t slen = strlen(s);
  if ((slen & 1u) != 0u || (slen / 2u) > max_len) return -1;
  for (size_t i = 0; i < slen / 2u; i++) {
    int hi = hex_val(s[2 * i]);
    int lo = hex_val(s[2 * i + 1]);
    if (hi < 0 || lo < 0) return -1;
    out[i] = (uint8_t)((hi << 4) | lo);
  }
  *out_len = slen / 2u;
  return 0;
}

static void write_le32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v & 0xFFu);
  p[1] = (uint8_t)((v >> 8) & 0xFFu);
  p[2] = (uint8_t)((v >> 16) & 0xFFu);
  p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

int main(int argc, char **argv) {
  if (argc < 2) {
    fprintf(stderr, "usage: %s FILE.bin | --hex PK SIG MSG | --batch FILE.txt\n", argv[0]);
    return 2;
  }
  if (strcmp(argv[1], "--hex") == 0) {
    if (argc != 5) {
      fprintf(stderr, "usage: %s --hex PK SIG MSG\n", argv[0]);
      return 2;
    }
    uint8_t pk[32], sig[64];
    static uint8_t msg[BIP340_MAX_MSG];
    size_t pk_len = 0, sig_len = 0, msg_len = 0;
    if (parse_hex(argv[2], pk, 32, &pk_len) != 0 || pk_len != 32 ||
        parse_hex(argv[3], sig, 64, &sig_len) != 0 || sig_len != 64 ||
        parse_hex(argv[4], msg, BIP340_MAX_MSG, &msg_len) != 0) {
      fprintf(stderr, "bip340: ERR(bad_hex)\n");
      return 2;
    }
    uint32_t total = BIP340_HDR_BYTES + (uint32_t)msg_len;
    uint8_t *blob = (uint8_t *)malloc(total);
    if (!blob) return 2;
    write_le32(blob, BIP340_MAGIC);
    write_le32(blob + 4, (uint32_t)msg_len);
    memcpy(blob + 8, pk, 32);
    memcpy(blob + 40, sig, 64);
    if (msg_len) memcpy(blob + 104, msg, msg_len);
    int rc = bip340_run_blob(blob, total, host_putc);
    free(blob);
    return rc;
  }
  if (strcmp(argv[1], "--batch") == 0) {
    if (argc != 3) {
      fprintf(stderr, "usage: %s --batch FILE.txt\n", argv[0]);
      return 2;
    }
    FILE *f = fopen(argv[2], "r");
    if (!f) {
      perror("fopen");
      return 2;
    }
    static char line[140000];
    static uint8_t msg[BIP340_MAX_MSG];
    while (fgets(line, sizeof(line), f)) {
      char *tok1 = strtok(line, " \t\r\n");
      if (!tok1 || tok1[0] == '#') continue;
      char *tok2 = strtok(NULL, " \t\r\n");
      char *tok3 = strtok(NULL, " \t\r\n");
      if (!tok2 || !tok3) {
        puts("2 malformed");
        continue;
      }
      uint8_t pk[32], sig[64];
      size_t pk_len = 0, sig_len = 0, msg_len = 0;
      if (parse_hex(tok1, pk, 32, &pk_len) != 0 || pk_len != 32 ||
          parse_hex(tok2, sig, 64, &sig_len) != 0 || sig_len != 64 ||
          parse_hex(tok3, msg, BIP340_MAX_MSG, &msg_len) != 0) {
        puts("2 malformed");
        continue;
      }
      int rc = bip340_verify(pk, sig, msg, (uint32_t)msg_len);
      printf("%d %s\n", rc == BIP340_OK ? 1 : 0, bip340_err_name(rc));
    }
    fclose(f);
    return 0;
  }
  FILE *f = fopen(argv[1], "rb");
  if (!f) {
    perror("fopen");
    return 2;
  }
  if (fseek(f, 0, SEEK_END) != 0) {
    fclose(f);
    return 2;
  }
  long sz = ftell(f);
  if (sz < 0 || sz > 262144) {
    fclose(f);
    return 2;
  }
  rewind(f);
  uint8_t *buf = (uint8_t *)malloc((size_t)sz + 1u);
  if (!buf) {
    fclose(f);
    return 2;
  }
  size_t rd = fread(buf, 1, (size_t)sz, f);
  fclose(f);
  int rc = bip340_run_blob(buf, (uint32_t)rd, host_putc);
  free(buf);
  return rc;
}
