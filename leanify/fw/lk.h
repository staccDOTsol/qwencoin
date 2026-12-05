/* Leanify/1 resident kernel: the Lean 4 kernel step over export format 3.1.0 in LKB framing.
 *
 * One entry point, no libc, no allocation: the caller hands over the LKB words and one block of
 * working memory, and supplies lk_putc. Native, qemu and the in-weights RV32 chip run the same
 * code; only the platform file (main_native.c, main_rv.c) differs. */
#ifndef LEANIFY_LK_H
#define LEANIFY_LK_H
#include <stdint.h>

#define LKF_TRUST_PRIMS 1u /* treat Nat/String primitives as genuine without their pins (nanoda's model) */
#define LKF_PRINT_PINS 2u  /* print the pin digest of every declaration */
#define LKF_QUIET 4u       /* print the summary line only */

typedef struct {
  const uint32_t *lkb; /* the LKB file, 4-byte aligned */
  uint32_t lkb_words;
  uint32_t *mem; /* working memory */
  uint32_t mem_words;
  uint32_t cache_bits;   /* log2 entries of each lossy cache (infer, whnf, defeq, ...) */
  uint32_t hc_bits;      /* log2 entries of the hash-cons table, 0 = off */
  uint32_t memo_bits;    /* log2 entries of the traversal memo */
  uint32_t flags;
  uint32_t first, count; /* check declarations [first, first+count); count 0 = to the end */
  uint64_t fuel;         /* reduction steps per declaration, 0 = unbounded */
} lk_config;

/* Returns the number of rejected declarations, or -1 if the LKB itself is malformed. */
int lk_run(const lk_config *cfg);

/* Platform hook: one output byte. */
void lk_putc(int c);

#endif
