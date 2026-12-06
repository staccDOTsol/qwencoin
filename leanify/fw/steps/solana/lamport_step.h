/* lamport_step.h: Exact u128 lamport conservation across pre/post account balances.
 * Matches Agave solana-transaction-context 4.4.2 (TransactionContext::pop lamport conservation).
 *
 * Uses explicit (uint64_t hi, uint64_t lo) carry addition (no __uint128_t) so it runs identically
 * on RV32IM+Zba and x86_64 and transcribes 1-to-1 to Lean 4 circuit_step. */
#ifndef LEANIFY_SOLANA_LAMPORT_STEP_H
#define LEANIFY_SOLANA_LAMPORT_STEP_H

#include "solana_common.h"

#define LAMPORT_MAX_ACCOUNTS 256u
#define LAMPORT_MAX_INPUT_LEN (4u + 16u * LAMPORT_MAX_ACCOUNTS)

typedef struct {
  uint8_t conserved;
  uint64_t pre_hi;
  uint64_t pre_lo;
  uint64_t post_hi;
  uint64_t post_lo;
} lamport_result_t;

static void lamport_sum128(const uint8_t *bytes, uint32_t n, uint64_t *hi_out, uint64_t *lo_out) {
  uint64_t hi = 0u, lo = 0u;
  for (uint32_t i = 0; i < n; i++) {
    uint64_t v = sol_rd_u64_le(bytes + i * 8u);
    uint64_t nlo = lo + v;
    if (nlo < lo) hi += 1u;
    lo = nlo;
  }
  *hi_out = hi;
  *lo_out = lo;
}

static int lamport_step_bytes(const uint8_t *buf, uint32_t len, lamport_result_t *out) {
  if (len < 4u) return -1;
  uint32_t n = sol_rd_u32_le(buf);
  if (n > LAMPORT_MAX_ACCOUNTS) return -1;
  if (len != 4u + 16u * n) return -1;
  lamport_sum128(buf + 4u, n, &out->pre_hi, &out->pre_lo);
  lamport_sum128(buf + 4u + 8u * n, n, &out->post_hi, &out->post_lo);
  out->conserved = (out->pre_hi == out->post_hi && out->pre_lo == out->post_lo) ? 1u : 0u;
  return 0;
}

static void lamport_emit_line(const uint8_t digest[32], const lamport_result_t *res) {
  sol_puts("lamport sha256=");
  sol_put_hex_bytes(digest, 32u);
  sol_puts(" ok=");
  sol_put_u64_dec((uint64_t)res->conserved);
  sol_puts(" pre=");
  sol_put_u64_hex(res->pre_hi);
  sol_put_u64_hex(res->pre_lo);
  sol_puts(" post=");
  sol_put_u64_hex(res->post_hi);
  sol_put_u64_hex(res->post_lo);
  sol_putc('\n');
}

#endif /* LEANIFY_SOLANA_LAMPORT_STEP_H */
