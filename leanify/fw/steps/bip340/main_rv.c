/* main_rv.c: BIP340 Schnorr verify firmware for the leanify RV32 chip and qemu-riscv32.
 *
 * Input modes:
 *   Default (static):       bip340_blob.S links the B340 binary input into .rodata (DROM).
 *   -DBIP340_DROM_DYNAMIC:  reads input directly from DROM base 0x20000 (128 KB window).
 *
 * Output via putchar: ecall a7=1 on chip, write(2) (a7=64) under -DQEMU.
 * Exit via ecall a7=93: 0 valid, 1 rejected, 2 malformed.
 */
#include "bip340.h"

static inline long ecall3(long n, long a0, long a1, long a2) {
  register long r0 __asm__("a0") = a0, r1 __asm__("a1") = a1, r2 __asm__("a2") = a2, r7 __asm__("a7") = n;
  __asm__ volatile("ecall" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r7) : "memory");
  return r0;
}

static void rv_putc(int c) {
#ifdef QEMU
  char b = (char)c;
  ecall3(64, 1, (long)&b, 1);
#else
  ecall3(1, c & 0xFF, 0, 0);
#endif
}

static void __attribute__((noreturn)) rv_exit(int code) {
  for (;;) ecall3(93, code, 0, 0);
}

void *memset(void *d, int c, unsigned long n) {
  unsigned char *p = d;
  while (n--) *p++ = (unsigned char)c;
  return d;
}
void *memcpy(void *d, const void *s, unsigned long n) {
  unsigned char *p = d;
  const unsigned char *q = s;
  while (n--) *p++ = *q++;
  return d;
}
void *memmove(void *d, const void *s, unsigned long n) {
  unsigned char *p = d;
  const unsigned char *q = s;
  if (p < q)
    while (n--) *p++ = *q++;
  else
    while (n--) p[n] = q[n];
  return d;
}
int memcmp(const void *a, const void *b, unsigned long n) {
  const unsigned char *p = a, *q = b;
  for (; n; n--, p++, q++)
    if (*p != *q) return *p - *q;
  return 0;
}

#ifndef BIP340_DROM_DYNAMIC
extern const uint8_t bip340_blob[], bip340_blob_end[];
#endif

int main(void) {
#ifdef BIP340_DROM_DYNAMIC
  const uint8_t *blob = (const uint8_t *)(uintptr_t)0x20000u;
  uint32_t blob_len = 131072u; /* full 128 KB DROM */
#else
  const uint8_t *blob = bip340_blob;
  uint32_t blob_len = (uint32_t)(bip340_blob_end - bip340_blob);
#endif
  return bip340_run_blob(blob, blob_len, rv_putc);
}

__attribute__((naked, noreturn, section(".text.init"))) void _start(void) {
  __asm__ volatile("la sp, __stack_top\n"
                   "call main\n"
                   "j rv_exit_tail\n");
}
__attribute__((noreturn, used)) void rv_exit_tail(int code) { rv_exit(code); }
