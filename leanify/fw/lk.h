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

/* operating modes (lk_config.mode) */
enum {
  LKM_CHECK = 0,     /* default: check declarations in LKB */
  LKM_CANONICAL = 1, /* §2: canonical(type) printer and byte-equality sentence checker */
  LKM_SEARCH = 2,    /* §1: deterministic proof search search_step(agenda, goal, fuel) */
  LKM_TACTIC = 3,    /* §4: tactic_step script execution + kernel check */
  LKM_ELAB = 4,      /* §4: elab_step pinned surface elaborator + kernel check */
  LKM_SELECT = 5,    /* §3: select_axioms (candidates, charter, preference, intersection) */
  LKM_ENV_CHECK = 6, /* §7: environment contradiction check (search to False within fuel) */
};

/* Dynamic DROM extended header magic ('LKDM' little-endian):
 * [LKDM, mode, flags, fuel_lo, lkb_words, aux_len, lkb_words..., aux_bytes...]
 * If DROM[0] != LK_DROM_MAGIC, DROM is read as [lkb_words, lkb_words...] in default mode. */
#define LK_DROM_MAGIC 0x4D444B4Cu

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
  uint32_t mode;         /* LKM_* (0 = default declaration check) */
  const uint8_t *aux;    /* optional auxiliary bytes (sentence, search/tactic/elab/select spec) */
  uint32_t aux_len;      /* length of aux in bytes */
} lk_config;

/* Returns the number of rejected declarations, or -1 if the LKB itself is malformed. */
int lk_run(const lk_config *cfg);

/* Platform hook: one output byte. */
void lk_putc(int c);

#endif
