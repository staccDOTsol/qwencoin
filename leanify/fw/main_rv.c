/* main_rv.c: the resident kernel as firmware for the qwenputer RV32 machine, and for qemu-riscv32.
 *
 * The LKB is linked into read-only data (the machine's DROM) by lkb_blob.S, working memory is a
 * .bss array, and the stack sits at the top of RAM (crt0 below sets sp, so qemu runs with the
 * machine's stack). Output goes through putchar: ecall a7 = 1 on the machine, write(2) under
 * -DQEMU. The exit status goes through ecall a7 = 93: 0 nothing rejected, 1 something rejected,
 * 2 a malformed LKB or one that does not fit.
 *
 * Build-time configuration (-D): LK_MEM_WORDS, LK_FLAGS (LKF_*), LK_FIRST, LK_COUNT, LK_FUEL,
 * LK_CACHE_BITS, LK_HC_BITS, LK_MEMO_BITS, and the kernel capacities AUXN, UNDO_CAP, MAXT, MAXC,
 * MAXIX (lk_base.h). build_rv.sh has the configurations the chip runs. */
#include "lk.h"

#ifndef LK_MEM_WORDS
#define LK_MEM_WORDS 24576u
#endif
#ifndef LK_FLAGS
#define LK_FLAGS 0u
#endif
#ifndef LK_FIRST
#define LK_FIRST 0u
#endif
#ifndef LK_COUNT
#define LK_COUNT 0u
#endif
#ifndef LK_FUEL
#define LK_FUEL 0u
#endif
#ifndef LK_CACHE_BITS
#define LK_CACHE_BITS 6u
#endif
#ifndef LK_HC_BITS
#define LK_HC_BITS 9u
#endif
#ifndef LK_MEMO_BITS
#define LK_MEMO_BITS 6u
#endif

static inline long ecall3(long n, long a0, long a1, long a2) {
  register long r0 __asm__("a0") = a0, r1 __asm__("a1") = a1, r2 __asm__("a2") = a2, r7 __asm__("a7") = n;
  __asm__ volatile("ecall" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r7) : "memory");
  return r0;
}

void lk_putc(int c) {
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

/* gcc may lower struct copies and loops to these; -fno-tree-loop-distribute-patterns (build_rv.sh)
 * keeps it from turning their own loops back into calls */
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

extern const uint32_t lk_lkb[], lk_lkb_end[];
static uint32_t lk_mem[LK_MEM_WORDS];

int main(void) {
  lk_config c = {0};
  c.lkb = lk_lkb;
  c.lkb_words = (uint32_t)(lk_lkb_end - lk_lkb);
  c.mem = lk_mem;
  c.mem_words = LK_MEM_WORDS;
  c.cache_bits = LK_CACHE_BITS;
  c.hc_bits = LK_HC_BITS;
  c.memo_bits = LK_MEMO_BITS;
  c.flags = LK_FLAGS;
  c.first = LK_FIRST;
  c.count = LK_COUNT;
  c.fuel = LK_FUEL;
  int r = lk_run(&c);
  if (r < 0) {
    static const char msg[] = "lkb: malformed or does not fit\n";
    for (const char *p = msg; *p; p++) lk_putc(*p);
  }
  return r < 0 ? 2 : r > 0 ? 1 : 0;
}

/* entry: sp to the top of RAM (the linker script's __stack_top, the machine's SP_INIT) */
__attribute__((naked, noreturn, section(".text.init"))) void _start(void) {
  __asm__ volatile("la sp, __stack_top\n"
                   "call main\n"
                   "j rv_exit_tail\n");
}
__attribute__((noreturn, used)) void rv_exit_tail(int code) { rv_exit(code); }
