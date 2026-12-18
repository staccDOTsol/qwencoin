/* nash.h: Freestanding RV32IM+Zba Nash Equilibrium checker, finder, and SHA-256 commitment.
 *
 * Implements Spec 03 (`check`, `findPureNash`, `findMixedNash`, `SHA-256(encodeGame(G))`)
 * using bounded 128-bit (4x32-bit limb) exact rationals with 256-bit intermediate products
 * and strict overflow rejection (overflow -> REJECT, never wraps).
 *
 * No libc, no dynamic allocation. Output goes exclusively through `nash_putc(int)`.
 */
#ifndef LEANIFY_NASH_H
#define LEANIFY_NASH_H

#include <stdint.h>
#include <stddef.h>

/* Capacity bounds chosen to fit comfortably inside the 128 KB chip RAM (with 16 KB stack). */
#define NASH_MAX_PLAYERS   6u
#define NASH_MAX_ACTIONS   8u
#define NASH_MAX_PROFILES  256u
#define NASH_MAX_PAYOFFS   512u
#define NASH_MAX_K         6u
#define NASH_LIMBS         4u   /* 128-bit exact unsigned numerator & denominator */
#define NASH_WLIMBS        8u   /* 256-bit intermediate product & GCD width */

/* Packet mode tags */
#define NASH_MODE_CHECK      0u
#define NASH_MODE_FIND_PURE  1u
#define NASH_MODE_FIND_MIXED 2u

/* Strength tags (matching Lean `Strength`) */
#define NASH_STR_BEST_REPLY  0u
#define NASH_STR_DOMINANT    1u
#define NASH_STR_PURE_NASH   2u
#define NASH_STR_MIXED_NASH  3u

/* Profile tags (matching Lean `Profile`) */
#define NASH_PROF_PURE       0u
#define NASH_PROF_MIXED      1u

/* Status / error codes */
#define NASH_OK              0
#define NASH_ERR_REJECT      1
#define NASH_ERR_MALFORMED  -1
#define NASH_ERR_OVERFLOW   -2
#define NASH_ERR_CAPACITY   -3

/* Bounded multi-limb unsigned integer (little-endian 32-bit limbs). */
typedef struct {
  uint32_t w[NASH_LIMBS];
} nash_u128;

/* Bounded exact rational: sign (0 = non-negative, 1 = negative), reduced (gcd(num, den) = 1, den > 0). */
typedef struct {
  uint8_t   neg;
  nash_u128 num;
  nash_u128 den;
} nash_rat;

typedef struct {
  uint32_t num_players;
  uint32_t actions[NASH_MAX_PLAYERS];
  uint32_t total_profiles;
  uint32_t num_payoffs;
  nash_rat payoffs[NASH_MAX_PAYOFFS];
} nash_game;

/* Caller-supplied character output hook. */
void nash_putc(int c);

/* Execute one `NASH` binary packet of length `len`.
 * Returns 0 on ACCEPT/found, 1 on REJECT/not-found, 2 on malformed/overflow/capacity error. */
int nash_run(const uint8_t *buf, uint32_t len);

#endif /* LEANIFY_NASH_H */
