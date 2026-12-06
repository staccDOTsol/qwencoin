/* bip340.c: freestanding BIP340 Schnorr verification over secp256k1.
 *
 * - SHA-256 + BIP0340/challenge tagged hash
 * - Canonical 8x32-bit secp256k1 prime field arithmetic (p = 2^256 - 2^32 - 977)
 *   with unrolled branchless Comba multiplication/squaring
 * - Jacobian EC arithmetic (a = 0, b = 7) with secp256k1 GLV endomorphism
 *   (lambda^2 + lambda + 1 = 0 mod n, beta^3 = 1 mod p), 4-scalar 128-bit
 *   Shamir simultaneous multiplication, and Montgomery batch inversion
 * - Zero dynamic allocation, zero libc dependency.
 */
#include "bip340.h"

typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;

/* ============================================================================
 * SHA-256
 * ============================================================================ */

typedef struct {
  u32 h[8];
  u32 n;
  u64 len;
  u8 b[64];
} sha256_ctx;

static const u32 SHA_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};

static inline u32 ror32(u32 x, u32 r) { return (x >> r) | (x << (32u - r)); }

static void sha256_block(sha256_ctx *s, const u8 *p) {
  u32 w[64];
  for (u32 i = 0; i < 16; i++) {
    w[i] = ((u32)p[4 * i] << 24) | ((u32)p[4 * i + 1] << 16) | ((u32)p[4 * i + 2] << 8) | (u32)p[4 * i + 3];
  }
  for (u32 i = 16; i < 64; i++) {
    u32 s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
    u32 s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  u32 a = s->h[0], b = s->h[1], c = s->h[2], d = s->h[3];
  u32 e = s->h[4], f = s->h[5], g = s->h[6], h = s->h[7];
  for (u32 i = 0; i < 64; i++) {
    u32 t1 = h + (ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25)) + ((e & f) ^ (~e & g)) + SHA_K[i] + w[i];
    u32 t2 = (ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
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

static void sha256_init(sha256_ctx *s) {
  static const u32 iv[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                            0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
  for (u32 i = 0; i < 8; i++) s->h[i] = iv[i];
  s->n = 0;
  s->len = 0;
}

static void sha256_update(sha256_ctx *s, const u8 *p, u32 n) {
  s->len += n;
  while (n) {
    u32 k = (64u - s->n < n) ? (64u - s->n) : n;
    for (u32 i = 0; i < k; i++) s->b[s->n + i] = p[i];
    s->n += k;
    p += k;
    n -= k;
    if (s->n == 64u) {
      sha256_block(s, s->b);
      s->n = 0;
    }
  }
}

static void sha256_final(sha256_ctx *s, u8 out[32]) {
  u64 bits = s->len * 8u;
  u8 pad = 0x80u, z = 0u;
  sha256_update(s, &pad, 1);
  while (s->n != 56u) sha256_update(s, &z, 1);
  u8 lb[8];
  for (u32 i = 0; i < 8; i++) lb[i] = (u8)(bits >> (56u - 8u * i));
  sha256_update(s, lb, 8);
  for (u32 i = 0; i < 8; i++) {
    out[4 * i] = (u8)(s->h[i] >> 24);
    out[4 * i + 1] = (u8)(s->h[i] >> 16);
    out[4 * i + 2] = (u8)(s->h[i] >> 8);
    out[4 * i + 3] = (u8)(s->h[i]);
  }
}

void bip340_sha256(const u8 *data, u32 len, u8 out[32]) {
  sha256_ctx ctx;
  sha256_init(&ctx);
  sha256_update(&ctx, data, len);
  sha256_final(&ctx, out);
}

static void bip340_challenge_hash(const u8 r_bytes[32], const u8 pk[32], const u8 *msg, u32 msg_len, u8 out[32]) {
  static const u8 tag[17] = "BIP0340/challenge";
  u8 tag_hash[32];
  bip340_sha256(tag, 17u, tag_hash);
  sha256_ctx ctx;
  sha256_init(&ctx);
  sha256_update(&ctx, tag_hash, 32u);
  sha256_update(&ctx, tag_hash, 32u);
  sha256_update(&ctx, r_bytes, 32u);
  sha256_update(&ctx, pk, 32u);
  if (msg_len > 0u) sha256_update(&ctx, msg, msg_len);
  sha256_final(&ctx, out);
}

/* ============================================================================
 * 8x32-bit secp256k1 field & scalar arithmetic (p = 2^256 - 2^32 - 977)
 * ============================================================================ */

typedef struct {
  u32 v[8]; /* little-endian 32-bit limbs */
} fe_t;

static const fe_t FE_P = {{0xfffffc2fu, 0xfffffffeu, 0xffffffffu, 0xffffffffu,
                           0xffffffffu, 0xffffffffu, 0xffffffffu, 0xffffffffu}};

static const fe_t SCALAR_N = {{0xd0364141u, 0xbfd25e8cu, 0xaf48a03bu, 0xbaaedce6u,
                               0xfffffffeu, 0xffffffffu, 0xffffffffu, 0xffffffffu}};

static void u256_from_be(fe_t *out, const u8 b[32]) {
  for (int i = 0; i < 8; i++) {
    int off = 28 - 4 * i;
    out->v[i] = ((u32)b[off] << 24) | ((u32)b[off + 1] << 16) | ((u32)b[off + 2] << 8) | (u32)b[off + 3];
  }
}

static int u256_gte(const fe_t *a, const fe_t *b) {
  for (int i = 7; i >= 0; i--) {
    if (a->v[i] != b->v[i]) return a->v[i] > b->v[i];
  }
  return 1;
}

static void u256_sub_raw(fe_t *r, const fe_t *a, const fe_t *b) {
  u32 bw = 0;
  for (int i = 0; i < 8; i++) {
    u32 av = a->v[i], bv = b->v[i];
    u32 d = av - bv;
    u32 b1 = (av < bv);
    u32 d2 = d - bw;
    bw = b1 | (d < bw);
    r->v[i] = d2;
  }
}

static inline int fe_is_zero(const fe_t *a) {
  return (a->v[0] | a->v[1] | a->v[2] | a->v[3] | a->v[4] | a->v[5] | a->v[6] | a->v[7]) == 0u;
}

static inline int fe_eq(const fe_t *a, const fe_t *b) {
  u32 diff = 0;
  for (int i = 0; i < 8; i++) diff |= (a->v[i] ^ b->v[i]);
  return diff == 0u;
}

static inline int fe_is_even(const fe_t *a) { return (a->v[0] & 1u) == 0u; }

static void fe_set_u32(fe_t *r, u32 x) {
  r->v[0] = x;
  for (int i = 1; i < 8; i++) r->v[i] = 0u;
}

static void fe_add(fe_t *r, const fe_t *a, const fe_t *b) {
  u32 c = 0;
  for (int i = 0; i < 8; i++) {
    u32 s = a->v[i] + b->v[i];
    u32 c1 = (s < a->v[i]);
    u32 s2 = s + c;
    c = c1 | (s2 < s);
    r->v[i] = s2;
  }
  if (c || u256_gte(r, &FE_P)) u256_sub_raw(r, r, &FE_P);
}

static void fe_sub(fe_t *r, const fe_t *a, const fe_t *b) {
  u32 bw = 0;
  for (int i = 0; i < 8; i++) {
    u32 av = a->v[i], bv = b->v[i];
    u32 d = av - bv;
    u32 b1 = (av < bv);
    u32 d2 = d - bw;
    bw = b1 | (d < bw);
    r->v[i] = d2;
  }
  if (bw) {
    u32 c = 0;
    for (int i = 0; i < 8; i++) {
      u32 s = r->v[i] + FE_P.v[i];
      u32 c1 = (s < r->v[i]);
      u32 s2 = s + c;
      c = c1 | (s2 < s);
      r->v[i] = s2;
    }
  }
}

static void fe_neg(fe_t *r, const fe_t *a) {
  if (fe_is_zero(a))
    *r = *a;
  else
    u256_sub_raw(r, &FE_P, a);
}

/* Reduce 512-bit t[0..15] modulo p = 2^256 - (2^32 + 977). */
static void fe_reduce512(fe_t *r, const u32 t[16]) {
  u32 tmp[8];
  u64 c = 0;
  for (int i = 0; i < 8; i++) {
    u64 acc = (u64)t[i] + (u64)t[i + 8] * 977ull + c;
    if (i > 0) acc += (u64)t[i + 7];
    tmp[i] = (u32)acc;
    c = acc >> 32;
  }
  u64 hi = c + (u64)t[15];
  u64 acc0 = (u64)tmp[0] + hi * 977ull;
  r->v[0] = (u32)acc0;
  u64 k = acc0 >> 32;
  u64 acc1 = (u64)tmp[1] + hi + k;
  r->v[1] = (u32)acc1;
  u32 cy = (u32)(acc1 >> 32);
  for (int i = 2; i < 8; i++) {
    u32 s = tmp[i] + cy;
    cy = (s < tmp[i]);
    r->v[i] = s;
  }
  if (cy) {
    u32 s0 = r->v[0] + 977u;
    u32 c0 = (s0 < r->v[0]);
    r->v[0] = s0;
    u32 s1 = r->v[1] + 1u + c0;
    u32 c1 = (s1 < r->v[1]) || (c0 && s1 == r->v[1]);
    r->v[1] = s1;
    for (int i = 2; i < 8 && c1; i++) {
      r->v[i] += 1u;
      c1 = (r->v[i] == 0u);
    }
  }
  if (u256_gte(r, &FE_P)) u256_sub_raw(r, r, &FE_P);
}

#define MULADD(x, y) \
  do { \
    u64 _p = (u64)(u32)(x) * (u64)(u32)(y); \
    u32 _lo = (u32)_p, _hi = (u32)(_p >> 32); \
    c0 += _lo; \
    u32 _cy = (c0 < _lo); \
    c1 += _cy; \
    c2 += (c1 < _cy); \
    c1 += _hi; \
    c2 += (c1 < _hi); \
  } while (0)

#define MULADD2(x, y) \
  do { \
    u64 _p = (u64)(u32)(x) * (u64)(u32)(y); \
    u32 _lo = (u32)_p, _hi = (u32)(_p >> 32); \
    u32 _lo2 = _lo << 1, _hi2 = (_hi << 1) | (_lo >> 31); \
    c2 += (_hi >> 31); \
    c0 += _lo2; \
    u32 _cy = (c0 < _lo2); \
    c1 += _cy; \
    c2 += (c1 < _cy); \
    c1 += _hi2; \
    c2 += (c1 < _hi2); \
  } while (0)

#define EXTRACT(out) \
  do { \
    (out) = c0; \
    c0 = c1; \
    c1 = c2; \
    c2 = 0u; \
  } while (0)

static void fe_mul(fe_t *r, const fe_t *a, const fe_t *b) {
  const u32 a0 = a->v[0], a1 = a->v[1], a2 = a->v[2], a3 = a->v[3];
  const u32 a4 = a->v[4], a5 = a->v[5], a6 = a->v[6], a7 = a->v[7];
  const u32 b0 = b->v[0], b1 = b->v[1], b2 = b->v[2], b3 = b->v[3];
  const u32 b4 = b->v[4], b5 = b->v[5], b6 = b->v[6], b7 = b->v[7];
  u32 t[16];
  u32 c0 = 0, c1 = 0, c2 = 0;
  MULADD(a0, b0); EXTRACT(t[0]);
  MULADD(a0, b1); MULADD(a1, b0); EXTRACT(t[1]);
  MULADD(a0, b2); MULADD(a1, b1); MULADD(a2, b0); EXTRACT(t[2]);
  MULADD(a0, b3); MULADD(a1, b2); MULADD(a2, b1); MULADD(a3, b0); EXTRACT(t[3]);
  MULADD(a0, b4); MULADD(a1, b3); MULADD(a2, b2); MULADD(a3, b1); MULADD(a4, b0); EXTRACT(t[4]);
  MULADD(a0, b5); MULADD(a1, b4); MULADD(a2, b3); MULADD(a3, b2); MULADD(a4, b1); MULADD(a5, b0); EXTRACT(t[5]);
  MULADD(a0, b6); MULADD(a1, b5); MULADD(a2, b4); MULADD(a3, b3); MULADD(a4, b2); MULADD(a5, b1); MULADD(a6, b0); EXTRACT(t[6]);
  MULADD(a0, b7); MULADD(a1, b6); MULADD(a2, b5); MULADD(a3, b4); MULADD(a4, b3); MULADD(a5, b2); MULADD(a6, b1); MULADD(a7, b0); EXTRACT(t[7]);
  MULADD(a1, b7); MULADD(a2, b6); MULADD(a3, b5); MULADD(a4, b4); MULADD(a5, b3); MULADD(a6, b2); MULADD(a7, b1); EXTRACT(t[8]);
  MULADD(a2, b7); MULADD(a3, b6); MULADD(a4, b5); MULADD(a5, b4); MULADD(a6, b3); MULADD(a7, b2); EXTRACT(t[9]);
  MULADD(a3, b7); MULADD(a4, b6); MULADD(a5, b5); MULADD(a6, b4); MULADD(a7, b3); EXTRACT(t[10]);
  MULADD(a4, b7); MULADD(a5, b6); MULADD(a6, b5); MULADD(a7, b4); EXTRACT(t[11]);
  MULADD(a5, b7); MULADD(a6, b6); MULADD(a7, b5); EXTRACT(t[12]);
  MULADD(a6, b7); MULADD(a7, b6); EXTRACT(t[13]);
  MULADD(a7, b7); EXTRACT(t[14]);
  t[15] = c0;
  fe_reduce512(r, t);
}

static void fe_sqr(fe_t *r, const fe_t *a) {
  const u32 a0 = a->v[0], a1 = a->v[1], a2 = a->v[2], a3 = a->v[3];
  const u32 a4 = a->v[4], a5 = a->v[5], a6 = a->v[6], a7 = a->v[7];
  u32 t[16];
  u32 c0 = 0, c1 = 0, c2 = 0;
  MULADD(a0, a0); EXTRACT(t[0]);
  MULADD2(a0, a1); EXTRACT(t[1]);
  MULADD2(a0, a2); MULADD(a1, a1); EXTRACT(t[2]);
  MULADD2(a0, a3); MULADD2(a1, a2); EXTRACT(t[3]);
  MULADD2(a0, a4); MULADD2(a1, a3); MULADD(a2, a2); EXTRACT(t[4]);
  MULADD2(a0, a5); MULADD2(a1, a4); MULADD2(a2, a3); EXTRACT(t[5]);
  MULADD2(a0, a6); MULADD2(a1, a5); MULADD2(a2, a4); MULADD(a3, a3); EXTRACT(t[6]);
  MULADD2(a0, a7); MULADD2(a1, a6); MULADD2(a2, a5); MULADD2(a3, a4); EXTRACT(t[7]);
  MULADD2(a1, a7); MULADD2(a2, a6); MULADD2(a3, a5); MULADD(a4, a4); EXTRACT(t[8]);
  MULADD2(a2, a7); MULADD2(a3, a6); MULADD2(a4, a5); EXTRACT(t[9]);
  MULADD2(a3, a7); MULADD2(a4, a6); MULADD(a5, a5); EXTRACT(t[10]);
  MULADD2(a4, a7); MULADD2(a5, a6); EXTRACT(t[11]);
  MULADD2(a5, a7); MULADD(a6, a6); EXTRACT(t[12]);
  MULADD2(a6, a7); EXTRACT(t[13]);
  MULADD(a7, a7); EXTRACT(t[14]);
  t[15] = c0;
  fe_reduce512(r, t);
}

static void fe_sqrn(fe_t *r, const fe_t *a, int n) {
  fe_t t = *a;
  for (int i = 0; i < n; i++) fe_sqr(&t, &t);
  *r = t;
}

/* Shared prefix of secp256k1 addition chains for (p+1)/4 and (p-2). */
static void fe_chain_prefix(const fe_t *x1, fe_t *x2_out, fe_t *x22_out, fe_t *x223_out) {
  fe_t t, x2, x3, x6, x9, x11, x22, x44, x88, x176, x220, x223;
  fe_sqr(&t, x1); fe_mul(&x2, &t, x1);
  fe_sqr(&t, &x2); fe_mul(&x3, &t, x1);
  fe_sqrn(&t, &x3, 3); fe_mul(&x6, &t, &x3);
  fe_sqrn(&t, &x6, 3); fe_mul(&x9, &t, &x3);
  fe_sqrn(&t, &x9, 2); fe_mul(&x11, &t, &x2);
  fe_sqrn(&t, &x11, 11); fe_mul(&x22, &t, &x11);
  fe_sqrn(&t, &x22, 22); fe_mul(&x44, &t, &x22);
  fe_sqrn(&t, &x44, 44); fe_mul(&x88, &t, &x44);
  fe_sqrn(&t, &x88, 88); fe_mul(&x176, &t, &x88);
  fe_sqrn(&t, &x176, 44); fe_mul(&x220, &t, &x44);
  fe_sqrn(&t, &x220, 3); fe_mul(&x223, &t, &x3);
  *x2_out = x2;
  *x22_out = x22;
  *x223_out = x223;
}

/* Compute y = a^((p+1)/4) mod p; returns 1 iff y^2 == a (mod p). */
static int fe_sqrt(fe_t *out, const fe_t *a) {
  fe_t x2, x22, x223, t, y, chk;
  fe_chain_prefix(a, &x2, &x22, &x223);
  fe_sqr(&t, &x223);
  fe_sqrn(&t, &t, 22); fe_mul(&t, &t, &x22);
  fe_sqrn(&t, &t, 4);
  fe_sqrn(&t, &t, 2); fe_mul(&t, &t, &x2);
  fe_sqrn(&y, &t, 2);
  fe_sqr(&chk, &y);
  if (!fe_eq(&chk, a)) return 0;
  *out = y;
  return 1;
}

/* Compute out = a^(p-2) mod p (modular inverse for non-zero a). */
static void fe_inv(fe_t *out, const fe_t *a) {
  fe_t x2, x22, x223, t;
  fe_chain_prefix(a, &x2, &x22, &x223);
  fe_sqr(&t, &x223);
  fe_sqrn(&t, &t, 22); fe_mul(&t, &t, &x22);
  fe_sqrn(&t, &t, 5); fe_mul(&t, &t, a);
  fe_sqrn(&t, &t, 3); fe_mul(&t, &t, &x2);
  fe_sqrn(&t, &t, 2); fe_mul(out, &t, a);
}

/* ============================================================================
 * secp256k1 GLV scalar decomposition (k = sgn1*r1 + sgn2*r2*lambda mod n)
 * ============================================================================ */

static void mul_shift_384(u32 c[4], const fe_t *k, const fe_t *g) {
  u32 t[16] = {0};
  for (int i = 0; i < 8; i++) {
    u64 ki = k->v[i], cy = 0;
    for (int j = 0; j < 8; j++) {
      u64 p = ki * (u64)g->v[j] + (u64)t[i + j] + cy;
      t[i + j] = (u32)p;
      cy = p >> 32;
    }
    t[i + 8] = (u32)cy;
  }
  u64 cy = (t[11] >> 31) & 1u;
  for (int i = 0; i < 4; i++) {
    u64 s = (u64)t[12 + i] + cy;
    c[i] = (u32)s;
    cy = s >> 32;
  }
}

static void mul128x160(u32 out[8], const u32 a[4], const u32 b[5]) {
  for (int i = 0; i < 8; i++) out[i] = 0;
  for (int i = 0; i < 4; i++) {
    u64 ai = a[i], cy = 0;
    for (int j = 0; j < 5 && i + j < 8; j++) {
      u64 p = ai * (u64)b[j] + (u64)out[i + j] + cy;
      out[i + j] = (u32)p;
      cy = p >> 32;
    }
    if (i + 5 < 8) out[i + 5] = (u32)cy;
  }
}

static void glv_split(u32 r1[4], int *neg1, u32 r2[4], int *neg2, const fe_t *k) {
  static const fe_t G1 = {{0x45dbb031u, 0xe893209au, 0x71e8ca7fu, 0x3daa8a14u,
                           0x9284eb15u, 0xe86c90e4u, 0xa7d46bcdu, 0x3086d221u}};
  static const fe_t G2 = {{0x8ac47f71u, 0x1571b4aeu, 0x9df506c6u, 0x221208acu,
                           0x0abfe4c4u, 0x6f547fa9u, 0x010e8828u, 0xe4437ed6u}};
  static const u32 A1[5] = {0x9284eb15u, 0xe86c90e4u, 0xa7d46bcdu, 0x3086d221u, 0u};
  static const u32 B1N[5] = {0x0abfe4c3u, 0x6f547fa9u, 0x010e8828u, 0xe4437ed6u, 0u};
  static const u32 A2[5] = {0x9d44cfd8u, 0x57c1108du, 0xa8e2f3f6u, 0x14ca50f7u, 0x1u};
  static const u32 B2[5] = {0x9284eb15u, 0xe86c90e4u, 0xa7d46bcdu, 0x3086d221u, 0u};

  u32 c1[4], c2[4], p1[8], p2[8];
  mul_shift_384(c1, k, &G1);
  mul_shift_384(c2, k, &G2);

  mul128x160(p1, c1, B1N);
  mul128x160(p2, c2, B2);
  fe_t up1, up2, diff;
  for (int i = 0; i < 8; i++) {
    up1.v[i] = p1[i];
    up2.v[i] = p2[i];
  }
  if (u256_gte(&up1, &up2)) {
    u256_sub_raw(&diff, &up1, &up2);
    *neg2 = 0;
  } else {
    u256_sub_raw(&diff, &up2, &up1);
    *neg2 = 1;
  }
  for (int i = 0; i < 4; i++) r2[i] = diff.v[i];

  mul128x160(p1, c1, A1);
  mul128x160(p2, c2, A2);
  fe_t sum;
  u64 cy = 0;
  for (int i = 0; i < 8; i++) {
    u64 s = (u64)p1[i] + (u64)p2[i] + cy;
    sum.v[i] = (u32)s;
    cy = s >> 32;
  }
  if (cy == 0 && u256_gte(k, &sum)) {
    u256_sub_raw(&diff, k, &sum);
    *neg1 = 0;
  } else {
    u256_sub_raw(&diff, &sum, k);
    *neg1 = 1;
  }
  for (int i = 0; i < 4; i++) r1[i] = diff.v[i];
}

/* ============================================================================
 * secp256k1 elliptic curve arithmetic (y^2 = x^3 + 7)
 * ============================================================================ */

typedef struct {
  fe_t x, y;
} ge_t;

typedef struct {
  fe_t x, y, z;
  int inf;
} gej_t;

static void gej_set_inf(gej_t *r) {
  fe_set_u32(&r->x, 0u);
  fe_set_u32(&r->y, 0u);
  fe_set_u32(&r->z, 0u);
  r->inf = 1;
}

static void gej_set_ge(gej_t *r, const ge_t *a) {
  r->x = a->x;
  r->y = a->y;
  fe_set_u32(&r->z, 1u);
  r->inf = 0;
}

static void ge_neg(ge_t *r, const ge_t *a) {
  r->x = a->x;
  fe_neg(&r->y, &a->y);
}

/* Jacobian point doubling (a = 0): 3M + 4S. */
static void gej_double(gej_t *r, const gej_t *a) {
  if (a->inf || fe_is_zero(&a->y)) {
    gej_set_inf(r);
    return;
  }
  fe_t A, B, C, M, S, t1, t2, x3, y3, z3;
  fe_sqr(&A, &a->x);
  fe_sqr(&B, &a->y);
  fe_sqr(&C, &B);
  fe_add(&M, &A, &A);
  fe_add(&M, &M, &A);
  fe_mul(&S, &a->x, &B);
  fe_add(&S, &S, &S);
  fe_add(&S, &S, &S);
  fe_sqr(&x3, &M);
  fe_add(&t1, &S, &S);
  fe_sub(&x3, &x3, &t1);
  fe_sub(&t1, &S, &x3);
  fe_mul(&y3, &M, &t1);
  fe_add(&t2, &C, &C);
  fe_add(&t2, &t2, &t2);
  fe_add(&t2, &t2, &t2);
  fe_sub(&y3, &y3, &t2);
  fe_mul(&z3, &a->y, &a->z);
  fe_add(&z3, &z3, &z3);
  r->x = x3;
  r->y = y3;
  r->z = z3;
  r->inf = 0;
}

/* Mixed Jacobian + Affine addition (Z2 = 1): 8M + 3S. */
static void gej_add_ge(gej_t *r, const gej_t *a, const ge_t *b) {
  if (a->inf) {
    gej_set_ge(r, b);
    return;
  }
  fe_t z1z1, u2, s2, h, rr, hh, hhh, v, t1, t2, x3, y3, z3;
  fe_sqr(&z1z1, &a->z);
  fe_mul(&u2, &b->x, &z1z1);
  fe_mul(&t1, &a->z, &z1z1);
  fe_mul(&s2, &b->y, &t1);
  fe_sub(&h, &u2, &a->x);
  fe_sub(&rr, &s2, &a->y);
  if (fe_is_zero(&h)) {
    if (fe_is_zero(&rr))
      gej_double(r, a);
    else
      gej_set_inf(r);
    return;
  }
  fe_sqr(&hh, &h);
  fe_mul(&hhh, &h, &hh);
  fe_mul(&v, &a->x, &hh);
  fe_sqr(&x3, &rr);
  fe_sub(&x3, &x3, &hhh);
  fe_add(&t1, &v, &v);
  fe_sub(&x3, &x3, &t1);
  fe_sub(&t1, &v, &x3);
  fe_mul(&y3, &rr, &t1);
  fe_mul(&t2, &a->y, &hhh);
  fe_sub(&y3, &y3, &t2);
  fe_mul(&z3, &a->z, &h);
  r->x = x3;
  r->y = y3;
  r->z = z3;
  r->inf = 0;
}

/* BIP340 lift_x: decode x-only pubkey into affine point P with even y. */
static int lift_x(ge_t *P, const u8 pk[32]) {
  fe_t x, x2, x3, c, y, seven;
  u256_from_be(&x, pk);
  if (u256_gte(&x, &FE_P)) return BIP340_ERR_PK_RANGE;
  fe_sqr(&x2, &x);
  fe_mul(&x3, &x2, &x);
  fe_set_u32(&seven, 7u);
  fe_add(&c, &x3, &seven);
  if (!fe_sqrt(&y, &c)) return BIP340_ERR_PK_CURVE;
  if (!fe_is_even(&y)) fe_neg(&y, &y);
  P->x = x;
  P->y = y;
  return BIP340_OK;
}

/* Montgomery batch-convert 15 Jacobian points to affine with one fe_inv. */
static void batch_gej_to_ge(ge_t out[15], int out_inf[15], const gej_t in[15]) {
  fe_t prod[15], acc;
  fe_set_u32(&acc, 1u);
  for (int i = 0; i < 15; i++) {
    out_inf[i] = in[i].inf || fe_is_zero(&in[i].z);
    if (!out_inf[i]) fe_mul(&acc, &acc, &in[i].z);
    prod[i] = acc;
  }
  fe_t inv;
  fe_inv(&inv, &acc);
  for (int i = 14; i >= 0; i--) {
    if (out_inf[i]) continue;
    fe_t zi;
    if (i > 0) {
      fe_mul(&zi, &inv, &prod[i - 1]);
      fe_mul(&inv, &inv, &in[i].z);
    } else {
      zi = inv;
    }
    fe_t zi2, zi3;
    fe_sqr(&zi2, &zi);
    fe_mul(&zi3, &zi2, &zi);
    fe_mul(&out[i].x, &in[i].x, &zi2);
    fe_mul(&out[i].y, &in[i].y, &zi3);
  }
}

static inline u32 get_bit128(const u32 s[4], int bit) { return (s[bit >> 5] >> (bit & 31)) & 1u; }

int bip340_verify(const u8 pk[32], const u8 sig[64], const u8 *msg, u32 msg_len) {
  static const ge_t G_PT = {
      {{0x16f81798u, 0x59f2815bu, 0x2dce28d9u, 0x029bfcdbu, 0xce870b07u, 0x55a06295u, 0xf9dcbbacu, 0x79be667eu}},
      {{0xfb10d4b8u, 0x9c47d08fu, 0xa6855419u, 0xfd17b448u, 0x0e1108a8u, 0x5da4fbfcu, 0x26a3c465u, 0x483ada77u}}};
  static const fe_t BETA = {{0x719501eeu, 0xc1396c28u, 0x12f58995u, 0x9cf04975u,
                             0xac3434e9u, 0x6e64479eu, 0x657c0710u, 0x7ae96a2bu}};

  ge_t P;
  int rc = lift_x(&P, pk);
  if (rc != BIP340_OK) return rc;

  fe_t r, s, e;
  u256_from_be(&r, sig);
  if (u256_gte(&r, &FE_P)) return BIP340_ERR_R_RANGE;

  u256_from_be(&s, sig + 32);
  if (u256_gte(&s, &SCALAR_N)) return BIP340_ERR_S_RANGE;

  u8 e_bytes[32];
  bip340_challenge_hash(sig, pk, msg, msg_len, e_bytes);
  u256_from_be(&e, e_bytes);
  if (u256_gte(&e, &SCALAR_N)) u256_sub_raw(&e, &e, &SCALAR_N);

  /* GLV decompose s and e into 4x 128-bit scalars */
  u32 s1[4], s2[4], e1[4], e2[4];
  int ns1, ns2, ne1, ne2;
  glv_split(s1, &ns1, s2, &ns2, &s);
  glv_split(e1, &ne1, e2, &ne2, &e);

  ge_t base[4];
  base[0] = G_PT;
  fe_mul(&base[1].x, &G_PT.x, &BETA);
  base[1].y = G_PT.y;
  if (ns1) ge_neg(&base[0], &base[0]);
  if (ns2) ge_neg(&base[1], &base[1]);

  ge_neg(&base[2], &P);
  fe_mul(&base[3].x, &base[2].x, &BETA);
  base[3].y = base[2].y;
  if (ne1) ge_neg(&base[2], &base[2]);
  if (ne2) ge_neg(&base[3], &base[3]);

  /* Precompute 15 subset sums and batch-invert to affine */
  gej_t jtbl[15];
  for (int mask = 1; mask < 16; mask++) {
    int lsb = 0;
    while (!((mask >> lsb) & 1)) lsb++;
    int prev = mask ^ (1 << lsb);
    if (prev == 0)
      gej_set_ge(&jtbl[mask - 1], &base[lsb]);
    else
      gej_add_ge(&jtbl[mask - 1], &jtbl[prev - 1], &base[lsb]);
  }
  ge_t tbl[15];
  int tbl_inf[15];
  batch_gej_to_ge(tbl, tbl_inf, jtbl);

  /* Single 128-bit 4-scalar Shamir loop */
  gej_t R;
  gej_set_inf(&R);
  for (int bit = 127; bit >= 0; bit--) {
    if (!R.inf) gej_double(&R, &R);
    u32 idx = get_bit128(s1, bit) | (get_bit128(s2, bit) << 1) |
              (get_bit128(e1, bit) << 2) | (get_bit128(e2, bit) << 3);
    if (idx && !tbl_inf[idx - 1]) gej_add_ge(&R, &R, &tbl[idx - 1]);
  }

  if (R.inf || fe_is_zero(&R.z)) return BIP340_ERR_INF;

  /* Fast check R.x == r in Jacobian coordinates: R.x == r * Z^2 (mod p) */
  fe_t z2, rz2;
  fe_sqr(&z2, &R.z);
  fe_mul(&rz2, &r, &z2);
  if (!fe_eq(&R.x, &rz2)) return BIP340_ERR_RX_MISMATCH;

  /* Recover affine y = R.y * Z^-3 (mod p) and check evenness */
  fe_t zinv, zinv2, zinv3, ry;
  fe_inv(&zinv, &R.z);
  fe_sqr(&zinv2, &zinv);
  fe_mul(&zinv3, &zinv2, &zinv);
  fe_mul(&ry, &R.y, &zinv3);
  if (!fe_is_even(&ry)) return BIP340_ERR_RY_ODD;

  return BIP340_OK;
}

/* ============================================================================
 * Blob runner and formatting
 * ============================================================================ */

const char *bip340_err_name(int rc) {
  switch (rc) {
    case BIP340_OK: return "ok";
    case BIP340_ERR_PK_RANGE: return "pk_range";
    case BIP340_ERR_PK_CURVE: return "pk_curve";
    case BIP340_ERR_R_RANGE: return "r_range";
    case BIP340_ERR_S_RANGE: return "s_range";
    case BIP340_ERR_INF: return "inf";
    case BIP340_ERR_RX_MISMATCH: return "rx_mismatch";
    case BIP340_ERR_RY_ODD: return "ry_odd";
    default: return "malformed";
  }
}

static void emit_str(void (*putc_fn)(int), const char *s) {
  while (*s) putc_fn((unsigned char)*s++);
}

static void emit_hex(void (*putc_fn)(int), const u8 *b, u32 n) {
  static const char HEX[16] = "0123456789abcdef";
  for (u32 i = 0; i < n; i++) {
    putc_fn(HEX[b[i] >> 4]);
    putc_fn(HEX[b[i] & 0xFu]);
  }
}

static u32 read_le32(const u8 *p) {
  return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

int bip340_run_blob(const u8 *blob, u32 blob_len, void (*putc_fn)(int)) {
  if (!blob || blob_len < BIP340_HDR_BYTES) {
    emit_str(putc_fn, "bip340: ERR(malformed)\n");
    return 2;
  }
  const u8 *p = blob;
  u32 rem = blob_len;
  u32 w0 = read_le32(p);
  if (w0 != BIP340_MAGIC) {
    if (rem >= BIP340_HDR_BYTES + 4u && read_le32(p + 4) == BIP340_MAGIC) {
      u32 wc = w0;
      if (wc < (BIP340_HDR_BYTES / 4u) || wc > (rem - 4u) / 4u) {
        emit_str(putc_fn, "bip340: ERR(malformed)\n");
        return 2;
      }
      p += 4;
      rem = wc * 4u;
    } else {
      emit_str(putc_fn, "bip340: ERR(malformed)\n");
      return 2;
    }
  }
  u32 msg_len = read_le32(p + 4);
  if (msg_len > BIP340_MAX_MSG || msg_len > rem - BIP340_HDR_BYTES) {
    emit_str(putc_fn, "bip340: ERR(malformed)\n");
    return 2;
  }
  const u8 *pk = p + 8;
  const u8 *sig = p + 40;
  const u8 *msg = p + 104;

  /* Bind exact input bytes (pk || sig || msg) with resident SHA-256 */
  u8 input_hash[32];
  bip340_sha256(pk, 96u + msg_len, input_hash);

  int rc = bip340_verify(pk, sig, msg, msg_len);
  if (rc == BIP340_OK) {
    emit_str(putc_fn, "bip340: OK ");
    emit_hex(putc_fn, input_hash, 32u);
    putc_fn('\n');
    return 0;
  } else {
    emit_str(putc_fn, "bip340: REJECT(");
    emit_str(putc_fn, bip340_err_name(rc));
    emit_str(putc_fn, ") ");
    emit_hex(putc_fn, input_hash, 32u);
    putc_fn('\n');
    return 1;
  }
}
