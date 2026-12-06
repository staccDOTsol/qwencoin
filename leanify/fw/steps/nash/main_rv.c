/* main_rv.c: Freestanding RV32IM+Zba entry for nash_step (qwenputer chip & qemu-riscv32).
 *
 * Modes:
 *   - Default (static): links input NASH packet into .rodata (DROM) via nash_blob.S.
 *   - Dynamic (-DNASH_DROM_DYNAMIC): reads [uint32_t byte_len, payload_bytes...] from DROM base 0x20000.
 *
 * Output goes through ecall a7=1 on the chip (or write(1) via ecall a7=64 under -DQEMU).
 * Exit goes through ecall a7=93; global `exit` is also provided per Spec 06.
 */
#include "nash.h"

/* In dynamic mode, .rodata occupies 0x20000..~0x20300, so dynamic input starts at
 * DROM + 4 KB (0x21000, word offset 1024), leaving 124 KB for the [byte_len, payload...] packet. */
#ifndef NASH_DROM_BASE
#define NASH_DROM_BASE 0x21000u
#endif
#ifndef NASH_DROM_MAX_BYTES
#define NASH_DROM_MAX_BYTES (124u * 1024u - 4u)
#endif

static inline long ecall3(long n, long a0, long a1, long a2) {
  register long r0 __asm__("a0") = a0, r1 __asm__("a1") = a1, r2 __asm__("a2") = a2, r7 __asm__("a7") = n;
  __asm__ volatile("ecall" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r7) : "memory");
  return r0;
}

void nash_putc(int c) {
#ifdef QEMU
  char b = (char)c;
  ecall3(64, 1, (long)&b, 1);
#else
  ecall3(1, c & 0xFF, 0, 0);
#endif
}

/* Global `exit` symbol per Spec 06 so freestanding startup links cleanly. */
void __attribute__((noreturn)) exit(int code) {
  for (;;) ecall3(93, code, 0, 0);
}

void *memset(void *d, int c, unsigned long n) {
  unsigned char *p = (unsigned char *)d;
  while (n--) *p++ = (unsigned char)c;
  return d;
}

void *memcpy(void *d, const void *s, unsigned long n) {
  unsigned char *p = (unsigned char *)d;
  const unsigned char *q = (const unsigned char *)s;
  while (n--) *p++ = *q++;
  return d;
}

void *memmove(void *d, const void *s, unsigned long n) {
  unsigned char *p = (unsigned char *)d;
  const unsigned char *q = (const unsigned char *)s;
  if (p < q) {
    while (n--) *p++ = *q++;
  } else {
    while (n--) p[n] = q[n];
  }
  return d;
}

int memcmp(const void *a, const void *b, unsigned long n) {
  const unsigned char *p = (const unsigned char *)a;
  const unsigned char *q = (const unsigned char *)b;
  for (; n; n--, p++, q++) {
    if (*p != *q) return (int)*p - (int)*q;
  }
  return 0;
}

#ifndef NASH_DROM_DYNAMIC
extern const uint8_t nash_blob[], nash_blob_end[];
#endif

int main(void) {
#ifdef NASH_DROM_DYNAMIC
  const uint32_t *hdr = (const uint32_t *)(uintptr_t)NASH_DROM_BASE;
  uint32_t blen = hdr[0];
  if (blen > NASH_DROM_MAX_BYTES) {
    static const char msg[] = "verdict=REJECT(capacity)\n";
    for (const char *p = msg; *p; p++) nash_putc(*p);
    return 2;
  }
  const uint8_t *data = (const uint8_t *)(hdr + 1);
  return nash_run(data, blen);
#else
  uint32_t blen = (uint32_t)(nash_blob_end - nash_blob);
  return nash_run(nash_blob, blen);
#endif
}

__attribute__((naked, noreturn, section(".text.init"))) void _start(void) {
  __asm__ volatile("la sp, __stack_top\n"
                   "call main\n"
                   "j rv_exit_tail\n");
}

__attribute__((noreturn, used)) void rv_exit_tail(int code) {
  exit(code);
}
