/* solana_common.h: freestanding SHA-256, LE serialization, formatting, and RV32 ecall runtime
 * for Leanify/1 Solana pure slices (Workstream 6.3). */
#ifndef LEANIFY_SOLANA_COMMON_H
#define LEANIFY_SOLANA_COMMON_H

#include <stddef.h>
#include <stdint.h>

#ifdef NATIVE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#endif

/* ---------------------------------------------------------------------------
 * Little-endian byte helpers
 * --------------------------------------------------------------------------- */

static inline uint16_t sol_rd_u16_le(const uint8_t *p) {
  return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline uint32_t sol_rd_u32_le(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t sol_rd_u64_le(const uint8_t *p) {
  return (uint64_t)sol_rd_u32_le(p) | ((uint64_t)sol_rd_u32_le(p + 4) << 32);
}

static inline void sol_wr_u16_le(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v & 0xffu);
  p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static inline void sol_wr_u32_le(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v & 0xffu);
  p[1] = (uint8_t)((v >> 8) & 0xffu);
  p[2] = (uint8_t)((v >> 16) & 0xffu);
  p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static inline void sol_wr_u64_le(uint8_t *p, uint64_t v) {
  sol_wr_u32_le(p, (uint32_t)(v & 0xffffffffu));
  sol_wr_u32_le(p + 4, (uint32_t)(v >> 32));
}

/* ---------------------------------------------------------------------------
 * Freestanding FIPS 180-4 SHA-256 (IO warrant binding)
 * --------------------------------------------------------------------------- */

typedef struct {
  uint32_t h[8];
  uint32_t n;
  uint64_t len;
  uint8_t b[64];
} sol_sha_t;

static const uint32_t sol_sha_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};

static inline uint32_t sol_ror32(uint32_t x, uint32_t r) { return (x >> r) | (x << (32u - r)); }

static void sol_sha_block(sol_sha_t *s, const uint8_t *p) {
  uint32_t w[64];
  for (uint32_t i = 0; i < 16u; i++) {
    w[i] = ((uint32_t)p[4u * i] << 24) | ((uint32_t)p[4u * i + 1u] << 16) |
           ((uint32_t)p[4u * i + 2u] << 8) | (uint32_t)p[4u * i + 3u];
  }
  for (uint32_t i = 16u; i < 64u; i++) {
    uint32_t s0 = sol_ror32(w[i - 15u], 7u) ^ sol_ror32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
    uint32_t s1 = sol_ror32(w[i - 2u], 17u) ^ sol_ror32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
    w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
  }
  uint32_t a = s->h[0], b = s->h[1], c = s->h[2], d = s->h[3];
  uint32_t e = s->h[4], f = s->h[5], g = s->h[6], h = s->h[7];
  for (uint32_t i = 0; i < 64u; i++) {
    uint32_t t1 = h + (sol_ror32(e, 6u) ^ sol_ror32(e, 11u) ^ sol_ror32(e, 25u)) +
                  ((e & f) ^ (~e & g)) + sol_sha_k[i] + w[i];
    uint32_t t2 = (sol_ror32(a, 2u) ^ sol_ror32(a, 13u) ^ sol_ror32(a, 22u)) +
                  ((a & b) ^ (a & c) ^ (b & c));
    h = g;
    g = f;
    f = e;
    e = d + t1;
    d = c;
    c = b;
    b = a;
    a = t1 + t2;
  }
  s->h[0] += a;
  s->h[1] += b;
  s->h[2] += c;
  s->h[3] += d;
  s->h[4] += e;
  s->h[5] += f;
  s->h[6] += g;
  s->h[7] += h;
}

static void sol_sha_init(sol_sha_t *s) {
  static const uint32_t iv[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                                 0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
  for (uint32_t i = 0; i < 8u; i++) s->h[i] = iv[i];
  s->n = 0u;
  s->len = 0u;
}

static void sol_sha_put(sol_sha_t *s, const uint8_t *p, uint32_t n) {
  s->len += (uint64_t)n;
  while (n > 0u) {
    uint32_t k = (64u - s->n < n) ? (64u - s->n) : n;
    for (uint32_t i = 0; i < k; i++) s->b[s->n + i] = p[i];
    s->n += k;
    p += k;
    n -= k;
    if (s->n == 64u) {
      sol_sha_block(s, s->b);
      s->n = 0u;
    }
  }
}

static void sol_sha256(const uint8_t *data, uint32_t len, uint8_t out[32]) {
  sol_sha_t s;
  sol_sha_init(&s);
  sol_sha_put(&s, data, len);
  uint64_t bits = s.len * 8ULL;
  uint8_t pad = 0x80u, z = 0u;
  sol_sha_put(&s, &pad, 1u);
  while (s.n != 56u) sol_sha_put(&s, &z, 1u);
  uint8_t lb[8];
  for (uint32_t i = 0; i < 8u; i++) lb[i] = (uint8_t)(bits >> (56u - 8u * i));
  sol_sha_put(&s, lb, 8u);
  for (uint32_t i = 0; i < 8u; i++) {
    out[4u * i] = (uint8_t)(s.h[i] >> 24);
    out[4u * i + 1u] = (uint8_t)(s.h[i] >> 16);
    out[4u * i + 2u] = (uint8_t)(s.h[i] >> 8);
    out[4u * i + 3u] = (uint8_t)(s.h[i]);
  }
}

/* ---------------------------------------------------------------------------
 * Platform IO & Freestanding RV32 Startup
 * --------------------------------------------------------------------------- */

#ifndef NATIVE

static inline long sol_ecall3(long n, long a0, long a1, long a2) {
  register long r0 __asm__("a0") = a0;
  register long r1 __asm__("a1") = a1;
  register long r2 __asm__("a2") = a2;
  register long r7 __asm__("a7") = n;
  __asm__ volatile("ecall" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r7) : "memory");
  return r0;
}

/* Global exit doing ecall 93 (picolibc only defines _exit). */
void __attribute__((noreturn)) exit(int code) {
  for (;;) sol_ecall3(93, code, 0, 0);
}

void *memset(void *d, int c, size_t n) {
  unsigned char *p = (unsigned char *)d;
  while (n--) *p++ = (unsigned char)c;
  return d;
}

void *memcpy(void *d, const void *s, size_t n) {
  unsigned char *p = (unsigned char *)d;
  const unsigned char *q = (const unsigned char *)s;
  while (n--) *p++ = *q++;
  return d;
}

void *memmove(void *d, const void *s, size_t n) {
  unsigned char *p = (unsigned char *)d;
  const unsigned char *q = (const unsigned char *)s;
  if (p < q) {
    while (n--) *p++ = *q++;
  } else {
    while (n--) p[n] = q[n];
  }
  return d;
}

int memcmp(const void *a, const void *b, size_t n) {
  const unsigned char *p = (const unsigned char *)a;
  const unsigned char *q = (const unsigned char *)b;
  for (; n; n--, p++, q++) {
    if (*p != *q) return (int)*p - (int)*q;
  }
  return 0;
}

#ifdef QEMU_BATCH
static char sol_outbuf[4096];
static uint32_t sol_outlen = 0;

static void sol_flush(void) {
  uint32_t off = 0;
  while (off < sol_outlen) {
    long r = sol_ecall3(64, 1, (long)(sol_outbuf + off), (long)(sol_outlen - off));
    if (r <= 0) break;
    off += (uint32_t)r;
  }
  sol_outlen = 0;
}

static void sol_putc(int c) {
  sol_outbuf[sol_outlen++] = (char)c;
  if (sol_outlen == sizeof(sol_outbuf)) sol_flush();
}

static int sol_read_exact(uint8_t *dst, uint32_t n) {
  uint32_t off = 0;
  while (off < n) {
    long r = sol_ecall3(63, 0, (long)(dst + off), (long)(n - off));
    if (r <= 0) return -1;
    off += (uint32_t)r;
  }
  return 0;
}
#else
static void sol_flush(void) {}

static void sol_putc(int c) {
#ifdef QEMU
  char b = (char)c;
  sol_ecall3(64, 1, (long)&b, 1);
#else
  sol_ecall3(1, c & 0xff, 0, 0);
#endif
}
#endif

int main(void);

__attribute__((naked, noreturn, section(".text.init"))) void _start(void) {
  __asm__ volatile("la sp, __stack_top\n"
                   "call main\n"
                   "j exit\n");
}

#else /* NATIVE */

static void sol_putc(int c) { putchar(c); }
static void sol_flush(void) { fflush(stdout); }

#endif /* NATIVE */

/* ---------------------------------------------------------------------------
 * Formatting helpers (shared across chip, qemu, and native)
 * --------------------------------------------------------------------------- */

static void sol_puts(const char *s) {
  while (*s) sol_putc(*s++);
}

static void sol_put_hex_byte(uint8_t b) {
  static const char hex[] = "0123456789abcdef";
  sol_putc(hex[b >> 4]);
  sol_putc(hex[b & 0x0fu]);
}

static void sol_put_hex_bytes(const uint8_t *p, uint32_t n) {
  for (uint32_t i = 0; i < n; i++) sol_put_hex_byte(p[i]);
}

static void sol_put_u64_hex(uint64_t v) {
  static const char hex[] = "0123456789abcdef";
  for (int shift = 60; shift >= 0; shift -= 4) {
    sol_putc(hex[(v >> shift) & 0x0fu]);
  }
}

static void sol_put_u64_dec(uint64_t v) {
  char buf[24];
  int n = 0;
  if (v == 0u) {
    sol_putc('0');
    return;
  }
  while (v > 0u) {
    buf[n++] = (char)('0' + (v % 10u));
    v /= 10u;
  }
  while (n > 0) sol_putc(buf[--n]);
}

#endif /* LEANIFY_SOLANA_COMMON_H */
