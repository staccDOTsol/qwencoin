/* fee_step.h: Pure Agave fee calculation matching:
 *   - solana-fee 4.4.2: solana_fee::calculate_signature_fee
 *   - solana-compute-budget 4.4.2: ComputeBudgetLimits::get_prioritization_fee
 *   - solana-fee-structure 4.1.0: FeeDetails::total_fee
 *
 * Uses explicit 3-limb base-2^32 arithmetic (no __uint128_t) so it runs identically on RV32IM+Zba
 * and x86_64 and transcribes 1-to-1 to Lean 4 circuit_step. */
#ifndef LEANIFY_SOLANA_FEE_STEP_H
#define LEANIFY_SOLANA_FEE_STEP_H

#include "solana_common.h"

#define FEE_INPUT_LEN 52u
#define FEE_MICRO_LAMPORTS_PER_LAMPORT 1000000ULL

typedef struct {
  uint64_t num_transaction_signatures;
  uint64_t num_ed25519_signatures;
  uint64_t num_secp256k1_signatures;
  uint64_t num_secp256r1_signatures;
  uint64_t lamports_per_signature;
  uint64_t compute_unit_price;
  uint32_t compute_unit_limit;
} fee_input_t;

typedef struct {
  uint64_t sig_fee;
  uint64_t prio_fee;
  uint64_t total_fee;
} fee_output_t;

static inline uint64_t fee_sat_add64(uint64_t a, uint64_t b) {
  uint64_t r = a + b;
  return (r < a) ? UINT64_MAX : r;
}

static inline uint64_t fee_sat_mul64(uint64_t a, uint64_t b) {
  if (a != 0u && b > UINT64_MAX / a) return UINT64_MAX;
  return a * b;
}

/* Exact ceiling division: ceil((price * limit) / 1_000_000) clamped to UINT64_MAX. */
static uint64_t fee_prioritization(uint64_t price, uint32_t limit) {
  uint64_t p_lo = price & 0xffffffffULL;
  uint64_t p_hi = price >> 32;
  uint64_t lim = (uint64_t)limit;

  uint64_t lo_prod = p_lo * lim;
  uint64_t hi_prod = p_hi * lim;

  uint64_t t0 = (lo_prod & 0xffffffffULL) + (FEE_MICRO_LAMPORTS_PER_LAMPORT - 1ULL);
  uint64_t w0 = t0 & 0xffffffffULL;
  uint64_t c0 = t0 >> 32;

  uint64_t t1 = (lo_prod >> 32) + (hi_prod & 0xffffffffULL) + c0;
  uint64_t w1 = t1 & 0xffffffffULL;
  uint64_t c1 = t1 >> 32;

  uint64_t w2 = (hi_prod >> 32) + c1;

  uint64_t q2 = w2 / FEE_MICRO_LAMPORTS_PER_LAMPORT;
  uint64_t r2 = w2 % FEE_MICRO_LAMPORTS_PER_LAMPORT;

  uint64_t n1 = (r2 << 32) | w1;
  uint64_t q1 = n1 / FEE_MICRO_LAMPORTS_PER_LAMPORT;
  uint64_t r1 = n1 % FEE_MICRO_LAMPORTS_PER_LAMPORT;

  uint64_t n0 = (r1 << 32) | w0;
  uint64_t q0 = n0 / FEE_MICRO_LAMPORTS_PER_LAMPORT;

  if (q2 != 0u) return UINT64_MAX;
  return (q1 << 32) | q0;
}

static void fee_decode_input(const uint8_t buf[FEE_INPUT_LEN], fee_input_t *in) {
  in->num_transaction_signatures = sol_rd_u64_le(buf + 0u);
  in->num_ed25519_signatures = sol_rd_u64_le(buf + 8u);
  in->num_secp256k1_signatures = sol_rd_u64_le(buf + 16u);
  in->num_secp256r1_signatures = sol_rd_u64_le(buf + 24u);
  in->lamports_per_signature = sol_rd_u64_le(buf + 32u);
  in->compute_unit_price = sol_rd_u64_le(buf + 40u);
  in->compute_unit_limit = sol_rd_u32_le(buf + 48u);
}

static void fee_step(const fee_input_t *in, fee_output_t *out) {
  uint64_t sigs = fee_sat_add64(in->num_transaction_signatures, in->num_ed25519_signatures);
  sigs = fee_sat_add64(sigs, in->num_secp256k1_signatures);
  sigs = fee_sat_add64(sigs, in->num_secp256r1_signatures);
  out->sig_fee = fee_sat_mul64(sigs, in->lamports_per_signature);
  out->prio_fee = fee_prioritization(in->compute_unit_price, in->compute_unit_limit);
  out->total_fee = fee_sat_add64(out->sig_fee, out->prio_fee);
}

static void fee_emit_line(const uint8_t digest[32], const fee_output_t *out) {
  sol_puts("fee sha256=");
  sol_put_hex_bytes(digest, 32u);
  sol_puts(" sig=");
  sol_put_u64_dec(out->sig_fee);
  sol_puts(" prio=");
  sol_put_u64_dec(out->prio_fee);
  sol_puts(" total=");
  sol_put_u64_dec(out->total_fee);
  sol_putc('\n');
}

#endif /* LEANIFY_SOLANA_FEE_STEP_H */
