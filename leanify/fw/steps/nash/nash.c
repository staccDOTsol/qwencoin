/* nash.c: Freestanding RV32 C implementation of nash_step (Spec 03 / Workstream 6.5).
 *
 * Features:
 *   - 128-bit bounded exact rationals (256-bit intermediates + Stein binary GCD, strict overflow reject)
 *   - Canonical encodeGame(G) + FIPS 180-4 SHA-256 matching Lean's `gameHash G` byte-for-byte
 *   - Deviation scan for BestReply, Dominant, PureNash
 *   - Exact mixed-strategy verification (valid distributions, support <= k, best-reply & indifference)
 *   - Support-enumeration finder with exact rational Gaussian elimination (output re-checked!)
 */
#include "nash.h"

/* -------------------------------------------------------------------------- */
/* Output helpers (no libc)                                                   */
/* -------------------------------------------------------------------------- */

static void put_str(const char *s) {
  while (*s) nash_putc((unsigned char)*s++);
}

static void put_hex_byte(uint8_t b) {
  static const char hx[] = "0123456789abcdef";
  nash_putc(hx[(b >> 4) & 0xFu]);
  nash_putc(hx[b & 0xFu]);
}

static void put_u32(uint32_t v) {
  char buf[12];
  int n = 0;
  if (v == 0u) {
    nash_putc('0');
    return;
  }
  while (v > 0u) {
    buf[n++] = (char)('0' + (v % 10u));
    v /= 10u;
  }
  while (n > 0) nash_putc(buf[--n]);
}

/* -------------------------------------------------------------------------- */
/* Standalone SHA-256 (FIPS 180-4)                                            */
/* -------------------------------------------------------------------------- */

typedef struct {
  uint32_t h[8];
  uint8_t  blk[64];
  uint32_t blen;
  uint64_t total_bytes;
} sha256_ctx;

static const uint32_t SHA_K[64] = {
  1116352408u, 1899447441u, 3049323471u, 3921009573u,
   961987163u, 1508970993u, 2453635748u, 2870763221u,
  3624381080u,  310598401u,  607225278u, 1426881987u,
  1925078388u, 2162078206u, 2614888103u, 3248222580u,
  3835390401u, 4022224774u,  264347078u,  604807628u,
   770255983u, 1249150122u, 1555081692u, 1996064986u,
  2554220882u, 2821834349u, 2952996808u, 3210313671u,
  3336571891u, 3584528711u,  113926993u,  338241895u,
   666307205u,  773529912u, 1294757372u, 1396182291u,
  1695183700u, 1986661051u, 2177026350u, 2456956037u,
  2730485921u, 2820302411u, 3259730800u, 3345764771u,
  3516065817u, 3600352804u, 4094571909u,  275423344u,
   430227734u,  506948616u,  659060556u,  883997877u,
   958139571u, 1322822218u, 1537002063u, 1747873779u,
  1955562222u, 2024104815u, 2227730452u, 2361852424u,
  2428436474u, 2756734187u, 3204031479u, 3329325298u
};

static inline uint32_t rotr32(uint32_t x, uint32_t n) {
  return (x >> n) | (x << (32u - n));
}

static void sha256_init(sha256_ctx *c) {
  c->h[0] = 1779033703u; c->h[1] = 3144134277u;
  c->h[2] = 1013904242u; c->h[3] = 2773480762u;
  c->h[4] = 1359893119u; c->h[5] = 2600822924u;
  c->h[6] =  528734635u; c->h[7] = 1541459225u;
  c->blen = 0u;
  c->total_bytes = 0u;
}

static void sha256_compress(sha256_ctx *c, const uint8_t b[64]) {
  uint32_t w[64];
  for (uint32_t i = 0; i < 16u; i++) {
    w[i] = ((uint32_t)b[4u * i] << 24) | ((uint32_t)b[4u * i + 1u] << 16) |
           ((uint32_t)b[4u * i + 2u] << 8) | (uint32_t)b[4u * i + 3u];
  }
  for (uint32_t i = 16u; i < 64u; i++) {
    uint32_t s0 = rotr32(w[i - 15u], 7u) ^ rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
    uint32_t s1 = rotr32(w[i - 2u], 17u) ^ rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
    w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
  }
  uint32_t a = c->h[0], bb = c->h[1], cc = c->h[2], d = c->h[3];
  uint32_t e = c->h[4], f = c->h[5], g = c->h[6], hh = c->h[7];
  for (uint32_t i = 0; i < 64u; i++) {
    uint32_t S1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
    uint32_t ch = (e & f) ^ ((~e) & g);
    uint32_t t1 = hh + S1 + ch + SHA_K[i] + w[i];
    uint32_t S0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
    uint32_t mj = (a & bb) ^ (a & cc) ^ (bb & cc);
    uint32_t t2 = S0 + mj;
    hh = g; g = f; f = e; e = d + t1;
    d = cc; cc = bb; bb = a; a = t1 + t2;
  }
  c->h[0] += a; c->h[1] += bb; c->h[2] += cc; c->h[3] += d;
  c->h[4] += e; c->h[5] += f;  c->h[6] += g;  c->h[7] += hh;
}

static void sha256_update(sha256_ctx *c, const uint8_t *data, uint32_t len) {
  c->total_bytes += len;
  for (uint32_t i = 0; i < len; i++) {
    c->blk[c->blen++] = data[i];
    if (c->blen == 64u) {
      sha256_compress(c, c->blk);
      c->blen = 0u;
    }
  }
}

static void sha256_update_u32be(sha256_ctx *c, uint32_t v) {
  uint8_t b[4];
  b[0] = (uint8_t)(v >> 24);
  b[1] = (uint8_t)(v >> 16);
  b[2] = (uint8_t)(v >> 8);
  b[3] = (uint8_t)(v);
  sha256_update(c, b, 4u);
}

static void sha256_final(sha256_ctx *c, uint8_t out[32]) {
  uint64_t bits = c->total_bytes * 8u;
  uint8_t pad = 0x80u;
  sha256_update(c, &pad, 1u);
  uint8_t z = 0u;
  while (c->blen != 56u) sha256_update(c, &z, 1u);
  uint8_t lb[8];
  for (int i = 7; i >= 0; i--) {
    lb[7 - i] = (uint8_t)((bits >> (i * 8)) & 0xFFu);
  }
  sha256_update(c, lb, 8u);
  for (uint32_t i = 0; i < 8u; i++) {
    out[4u * i]      = (uint8_t)(c->h[i] >> 24);
    out[4u * i + 1u] = (uint8_t)(c->h[i] >> 16);
    out[4u * i + 2u] = (uint8_t)(c->h[i] >> 8);
    out[4u * i + 3u] = (uint8_t)(c->h[i]);
  }
}

/* -------------------------------------------------------------------------- */
/* Bounded 256-bit unsigned big-integer arithmetic (8 x 32-bit limbs)         */
/* -------------------------------------------------------------------------- */

typedef struct {
  uint32_t w[NASH_WLIMBS];
} u256;

static void u256_zero(u256 *a) {
  for (uint32_t i = 0; i < NASH_WLIMBS; i++) a->w[i] = 0u;
}

static void u256_from_u128(u256 *dst, const nash_u128 *src) {
  for (uint32_t i = 0; i < NASH_LIMBS; i++) dst->w[i] = src->w[i];
  for (uint32_t i = NASH_LIMBS; i < NASH_WLIMBS; i++) dst->w[i] = 0u;
}

static int u256_to_u128(nash_u128 *dst, const u256 *src) {
  for (uint32_t i = NASH_LIMBS; i < NASH_WLIMBS; i++) {
    if (src->w[i] != 0u) return NASH_ERR_OVERFLOW;
  }
  for (uint32_t i = 0; i < NASH_LIMBS; i++) dst->w[i] = src->w[i];
  return NASH_OK;
}

static int u256_is_zero(const u256 *a) {
  for (uint32_t i = 0; i < NASH_WLIMBS; i++) {
    if (a->w[i] != 0u) return 0;
  }
  return 1;
}

static int u128_is_zero(const nash_u128 *a) {
  for (uint32_t i = 0; i < NASH_LIMBS; i++) {
    if (a->w[i] != 0u) return 0;
  }
  return 1;
}

static int u256_cmp(const u256 *a, const u256 *b) {
  for (int i = (int)NASH_WLIMBS - 1; i >= 0; i--) {
    if (a->w[i] < b->w[i]) return -1;
    if (a->w[i] > b->w[i]) return 1;
  }
  return 0;
}

static int u256_add(u256 *out, const u256 *a, const u256 *b) {
  uint64_t carry = 0u;
  for (uint32_t i = 0; i < NASH_WLIMBS; i++) {
    uint64_t s = (uint64_t)a->w[i] + (uint64_t)b->w[i] + carry;
    out->w[i] = (uint32_t)s;
    carry = s >> 32;
  }
  return carry ? NASH_ERR_OVERFLOW : NASH_OK;
}

/* Requires a >= b. */
static void u256_sub(u256 *out, const u256 *a, const u256 *b) {
  uint64_t borrow = 0u;
  for (uint32_t i = 0; i < NASH_WLIMBS; i++) {
    uint64_t av = a->w[i];
    uint64_t bv = (uint64_t)b->w[i] + borrow;
    if (av >= bv) {
      out->w[i] = (uint32_t)(av - bv);
      borrow = 0u;
    } else {
      out->w[i] = (uint32_t)(((uint64_t)1u << 32) + av - bv);
      borrow = 1u;
    }
  }
}

static void u256_shr1(u256 *a) {
  uint32_t carry = 0u;
  for (int i = (int)NASH_WLIMBS - 1; i >= 0; i--) {
    uint32_t next = a->w[i] & 1u;
    a->w[i] = (a->w[i] >> 1) | (carry << 31);
    carry = next;
  }
}

static int u256_shl1(u256 *a) {
  uint32_t carry = 0u;
  for (uint32_t i = 0; i < NASH_WLIMBS; i++) {
    uint32_t next = a->w[i] >> 31;
    a->w[i] = (a->w[i] << 1) | carry;
    carry = next;
  }
  return carry ? NASH_ERR_OVERFLOW : NASH_OK;
}

/* Exact 128 x 128 -> 256 multiplication (never overflows u256). */
static void u128_mul_wide(u256 *out, const nash_u128 *a, const nash_u128 *b) {
  u256_zero(out);
  for (uint32_t i = 0; i < NASH_LIMBS; i++) {
    uint64_t carry = 0u;
    for (uint32_t j = 0; j < NASH_LIMBS; j++) {
      uint64_t p = (uint64_t)a->w[i] * (uint64_t)b->w[j] + (uint64_t)out->w[i + j] + carry;
      out->w[i + j] = (uint32_t)p;
      carry = p >> 32;
    }
    uint32_t k = i + NASH_LIMBS;
    while (carry && k < NASH_WLIMBS) {
      uint64_t s = (uint64_t)out->w[k] + carry;
      out->w[k] = (uint32_t)s;
      carry = s >> 32;
      k++;
    }
  }
}

static uint32_t u256_bitlen(const u256 *a) {
  for (int i = (int)NASH_WLIMBS - 1; i >= 0; i--) {
    if (a->w[i] != 0u) {
      uint32_t x = a->w[i];
      uint32_t b = 0u;
      while (x != 0u) { x >>= 1; b++; }
      return (uint32_t)i * 32u + b;
    }
  }
  return 0u;
}

/* Exact binary long division: q = a / b, r = a % b (requires b != 0). */
static void u256_divmod(u256 *q, u256 *r, const u256 *a, const u256 *b) {
  u256_zero(q);
  u256_zero(r);
  uint32_t nbits = u256_bitlen(a);
  for (int bit = (int)nbits - 1; bit >= 0; bit--) {
    (void)u256_shl1(r);
    uint32_t limb = (uint32_t)bit >> 5;
    uint32_t off  = (uint32_t)bit & 31u;
    if ((a->w[limb] >> off) & 1u) r->w[0] |= 1u;
    if (u256_cmp(r, b) >= 0) {
      u256_sub(r, r, b);
      q->w[limb] |= (1u << off);
    }
  }
}

/* Stein's binary GCD on u256. */
static void u256_gcd(u256 *out, const u256 *a_in, const u256 *b_in) {
  u256 u = *a_in;
  u256 v = *b_in;
  if (u256_is_zero(&u)) { *out = v; return; }
  if (u256_is_zero(&v)) { *out = u; return; }
  uint32_t shift = 0u;
  while (((u.w[0] | v.w[0]) & 1u) == 0u) {
    u256_shr1(&u);
    u256_shr1(&v);
    shift++;
  }
  while ((u.w[0] & 1u) == 0u) u256_shr1(&u);
  for (;;) {
    while ((v.w[0] & 1u) == 0u) u256_shr1(&v);
    if (u256_cmp(&u, &v) > 0) {
      u256 tmp = u; u = v; v = tmp;
    }
    u256_sub(&v, &v, &u);
    if (u256_is_zero(&v)) break;
  }
  for (uint32_t i = 0; i < shift; i++) (void)u256_shl1(&u);
  *out = u;
}

/* -------------------------------------------------------------------------- */
/* Bounded Exact Rational Arithmetic (128-bit reduced, strict overflow)       */
/* -------------------------------------------------------------------------- */

static void rat_set_zero(nash_rat *r) {
  r->neg = 0u;
  for (uint32_t i = 0; i < NASH_LIMBS; i++) {
    r->num.w[i] = 0u;
    r->den.w[i] = 0u;
  }
  r->den.w[0] = 1u;
}

static void rat_set_i32(nash_rat *r, int32_t v) {
  rat_set_zero(r);
  if (v < 0) {
    r->neg = 1u;
    r->num.w[0] = (uint32_t)(-(int64_t)v);
  } else {
    r->neg = 0u;
    r->num.w[0] = (uint32_t)v;
  }
}

static int rat_is_zero(const nash_rat *r) {
  return u128_is_zero(&r->num);
}

static int rat_is_one(const nash_rat *r) {
  if (r->neg) return 0;
  if (r->num.w[0] != 1u || r->den.w[0] != 1u) return 0;
  for (uint32_t i = 1; i < NASH_LIMBS; i++) {
    if (r->num.w[i] != 0u || r->den.w[i] != 0u) return 0;
  }
  return 1;
}

/* Normalize wide signed fraction (neg, num256, den256) -> reduced nash_rat. */
static int rat_from_wide(nash_rat *out, uint8_t neg, const u256 *num, const u256 *den) {
  if (u256_is_zero(den)) return NASH_ERR_MALFORMED;
  if (u256_is_zero(num)) {
    rat_set_zero(out);
    return NASH_OK;
  }
  u256 g, qn, qd, rem;
  u256_gcd(&g, num, den);
  u256_divmod(&qn, &rem, num, &g);
  u256_divmod(&qd, &rem, den, &g);
  if (u256_to_u128(&out->num, &qn) != NASH_OK) return NASH_ERR_OVERFLOW;
  if (u256_to_u128(&out->den, &qd) != NASH_OK) return NASH_ERR_OVERFLOW;
  out->neg = neg ? 1u : 0u;
  return NASH_OK;
}

static int rat_cmp(const nash_rat *a, const nash_rat *b) {
  int az = rat_is_zero(a);
  int bz = rat_is_zero(b);
  if (az && bz) return 0;
  if (az) return b->neg ? 1 : -1;
  if (bz) return a->neg ? -1 : 1;
  if (a->neg != b->neg) return a->neg ? -1 : 1;
  u256 lhs, rhs;
  u128_mul_wide(&lhs, &a->num, &b->den);
  u128_mul_wide(&rhs, &b->num, &a->den);
  int c = u256_cmp(&lhs, &rhs);
  return a->neg ? -c : c;
}

static int rat_add(nash_rat *out, const nash_rat *a, const nash_rat *b) {
  if (rat_is_zero(a)) { *out = *b; return NASH_OK; }
  if (rat_is_zero(b)) { *out = *a; return NASH_OK; }
  u256 t1, t2, den, num;
  u128_mul_wide(&t1, &a->num, &b->den);
  u128_mul_wide(&t2, &b->num, &a->den);
  u128_mul_wide(&den, &a->den, &b->den);
  uint8_t neg = 0u;
  if (a->neg == b->neg) {
    if (u256_add(&num, &t1, &t2) != NASH_OK) return NASH_ERR_OVERFLOW;
    neg = a->neg;
  } else {
    int c = u256_cmp(&t1, &t2);
    if (c == 0) {
      rat_set_zero(out);
      return NASH_OK;
    } else if (c > 0) {
      u256_sub(&num, &t1, &t2);
      neg = a->neg;
    } else {
      u256_sub(&num, &t2, &t1);
      neg = b->neg;
    }
  }
  return rat_from_wide(out, neg, &num, &den);
}

static int rat_sub(nash_rat *out, const nash_rat *a, const nash_rat *b) {
  nash_rat nb = *b;
  if (!rat_is_zero(&nb)) nb.neg ^= 1u;
  return rat_add(out, a, &nb);
}

static int rat_mul(nash_rat *out, const nash_rat *a, const nash_rat *b) {
  if (rat_is_zero(a) || rat_is_zero(b)) {
    rat_set_zero(out);
    return NASH_OK;
  }
  u256 num, den;
  u128_mul_wide(&num, &a->num, &b->num);
  u128_mul_wide(&den, &a->den, &b->den);
  return rat_from_wide(out, (uint8_t)(a->neg ^ b->neg), &num, &den);
}

static int rat_div(nash_rat *out, const nash_rat *a, const nash_rat *b) {
  if (rat_is_zero(b)) return NASH_ERR_MALFORMED;
  if (rat_is_zero(a)) {
    rat_set_zero(out);
    return NASH_OK;
  }
  u256 num, den;
  u128_mul_wide(&num, &a->num, &b->den);
  u128_mul_wide(&den, &a->den, &b->num);
  return rat_from_wide(out, (uint8_t)(a->neg ^ b->neg), &num, &den);
}

/* Print u128 in decimal (for finder output). */
static void put_u128(const nash_u128 *v) {
  if (u128_is_zero(v)) { nash_putc('0'); return; }
  u256 cur;
  u256_from_u128(&cur, v);
  u256 ten, q, rem;
  u256_zero(&ten);
  ten.w[0] = 10u;
  char digits[44];
  int n = 0;
  while (!u256_is_zero(&cur)) {
    u256_divmod(&q, &rem, &cur, &ten);
    digits[n++] = (char)('0' + rem.w[0]);
    cur = q;
  }
  while (n > 0) nash_putc(digits[--n]);
}

static void put_rat(const nash_rat *r) {
  if (r->neg && !rat_is_zero(r)) nash_putc('-');
  put_u128(&r->num);
  nash_putc('/');
  put_u128(&r->den);
}

/* -------------------------------------------------------------------------- */
/* Canonical encodeGame(G) streaming SHA-256 (exact match with Lean `Core`)   */
/* -------------------------------------------------------------------------- */

static void sha256_update_u128_be_minimal(sha256_ctx *c, const nash_u128 *v) {
  uint8_t raw[NASH_LIMBS * 4u];
  uint32_t idx = 0u;
  for (int i = (int)NASH_LIMBS - 1; i >= 0; i--) {
    uint32_t w = v->w[i];
    raw[idx++] = (uint8_t)(w >> 24);
    raw[idx++] = (uint8_t)(w >> 16);
    raw[idx++] = (uint8_t)(w >> 8);
    raw[idx++] = (uint8_t)(w);
  }
  uint32_t start = 0u;
  while (start < idx && raw[start] == 0u) start++;
  uint32_t mlen = idx - start;
  sha256_update_u32be(c, mlen);
  if (mlen > 0u) sha256_update(c, raw + start, mlen);
}

static void sha256_update_rat(sha256_ctx *c, const nash_rat *r) {
  uint8_t sgn = (r->neg && !rat_is_zero(r)) ? 1u : 0u;
  sha256_update(c, &sgn, 1u);
  sha256_update_u128_be_minimal(c, &r->num);
  sha256_update_u128_be_minimal(c, &r->den);
}

static void hash_game(const nash_game *G, uint8_t digest[32]) {
  sha256_ctx c;
  sha256_init(&c);
  static const uint8_t magic[4] = { 0x51u, 0x57u, 0x47u, 0x31u }; /* "QWG1" */
  sha256_update(&c, magic, 4u);
  sha256_update_u32be(&c, G->num_players);
  for (uint32_t p = 0; p < G->num_players; p++) {
    sha256_update_u32be(&c, G->actions[p]);
  }
  for (uint32_t i = 0; i < G->num_payoffs; i++) {
    sha256_update_rat(&c, &G->payoffs[i]);
  }
  sha256_final(&c, digest);
}

/* -------------------------------------------------------------------------- */
/* Binary reader for NASH packets                                             */
/* -------------------------------------------------------------------------- */

typedef struct {
  const uint8_t *buf;
  uint32_t       len;
  uint32_t       pos;
} reader;

static int rd_u8(reader *r, uint8_t *out) {
  if (r->pos >= r->len) return NASH_ERR_MALFORMED;
  *out = r->buf[r->pos++];
  return NASH_OK;
}

static int rd_u32(reader *r, uint32_t *out) {
  if (r->pos + 4u > r->len) return NASH_ERR_MALFORMED;
  uint32_t v = ((uint32_t)r->buf[r->pos] << 24) |
               ((uint32_t)r->buf[r->pos + 1u] << 16) |
               ((uint32_t)r->buf[r->pos + 2u] << 8) |
               (uint32_t)r->buf[r->pos + 3u];
  r->pos += 4u;
  *out = v;
  return NASH_OK;
}

static int rd_u256_be(reader *r, u256 *out) {
  uint32_t blen = 0u;
  if (rd_u32(r, &blen) != NASH_OK) return NASH_ERR_MALFORMED;
  if (r->pos + blen > r->len) return NASH_ERR_MALFORMED;
  u256_zero(out);
  /* Skip any leading zero bytes when checking bit-width overflow. */
  uint32_t start = 0u;
  while (start < blen && r->buf[r->pos + start] == 0u) start++;
  uint32_t sig = blen - start;
  if (sig > NASH_WLIMBS * 4u) {
    r->pos += blen;
    return NASH_ERR_OVERFLOW;
  }
  for (uint32_t i = 0; i < sig; i++) {
    uint8_t byte = r->buf[r->pos + blen - 1u - i];
    out->w[i >> 2] |= ((uint32_t)byte << ((i & 3u) * 8u));
  }
  r->pos += blen;
  return NASH_OK;
}

static int rd_rat(reader *r, nash_rat *out) {
  uint8_t sgn = 0u;
  if (rd_u8(r, &sgn) != NASH_OK) return NASH_ERR_MALFORMED;
  if (sgn > 1u) return NASH_ERR_MALFORMED;
  u256 num, den;
  int rc = rd_u256_be(r, &num);
  if (rc != NASH_OK) return rc;
  rc = rd_u256_be(r, &den);
  if (rc != NASH_OK) return rc;
  return rat_from_wide(out, sgn, &num, &den);
}

static int rd_game(reader *r, nash_game *G) {
  uint8_t m0, m1, m2, m3;
  if (rd_u8(r, &m0) || rd_u8(r, &m1) || rd_u8(r, &m2) || rd_u8(r, &m3))
    return NASH_ERR_MALFORMED;
  if (m0 != 0x51u || m1 != 0x57u || m2 != 0x47u || m3 != 0x31u)
    return NASH_ERR_MALFORMED;
  if (rd_u32(r, &G->num_players) != NASH_OK) return NASH_ERR_MALFORMED;
  if (G->num_players == 0u || G->num_players > NASH_MAX_PLAYERS)
    return NASH_ERR_CAPACITY;
  uint32_t tot = 1u;
  for (uint32_t p = 0; p < G->num_players; p++) {
    if (rd_u32(r, &G->actions[p]) != NASH_OK) return NASH_ERR_MALFORMED;
    if (G->actions[p] == 0u || G->actions[p] > NASH_MAX_ACTIONS)
      return NASH_ERR_CAPACITY;
    if (tot > NASH_MAX_PROFILES / G->actions[p]) return NASH_ERR_CAPACITY;
    tot *= G->actions[p];
  }
  G->total_profiles = tot;
  if (tot > NASH_MAX_PAYOFFS / G->num_players) return NASH_ERR_CAPACITY;
  G->num_payoffs = tot * G->num_players;
  for (uint32_t i = 0; i < G->num_payoffs; i++) {
    int rc = rd_rat(r, &G->payoffs[i]);
    if (rc != NASH_OK) return rc;
  }
  return NASH_OK;
}

/* -------------------------------------------------------------------------- */
/* Game evaluation and equilibrium checking (matches Lean `check` 1-to-1)     */
/* -------------------------------------------------------------------------- */

static uint32_t profile_index(const nash_game *G, const uint32_t *prof) {
  uint32_t idx = 0u;
  for (uint32_t p = 0; p < G->num_players; p++) {
    idx = idx * G->actions[p] + prof[p];
  }
  return idx;
}

static const nash_rat *game_payoff(const nash_game *G, const uint32_t *prof, uint32_t p) {
  return &G->payoffs[profile_index(G, prof) * G->num_players + p];
}

static int valid_pure(const nash_game *G, const uint32_t *prof, uint32_t plen) {
  if (plen != G->num_players) return 0;
  for (uint32_t p = 0; p < G->num_players; p++) {
    if (prof[p] >= G->actions[p]) return 0;
  }
  return 1;
}

static int check_best_reply(const nash_game *G, const uint32_t *prof, uint32_t plen,
                            uint32_t player, const uint32_t *opp, uint32_t olen) {
  if (!valid_pure(G, prof, plen)) return 0;
  if (player >= G->num_players || olen != G->num_players) return 0;
  for (uint32_t q = 0; q < G->num_players; q++) {
    if (q != player && prof[q] != opp[q]) return 0;
  }
  const nash_rat *base = game_payoff(G, prof, player);
  uint32_t tmp[NASH_MAX_PLAYERS];
  for (uint32_t q = 0; q < G->num_players; q++) tmp[q] = prof[q];
  for (uint32_t a = 0; a < G->actions[player]; a++) {
    tmp[player] = a;
    if (rat_cmp(game_payoff(G, tmp, player), base) > 0) return 0;
  }
  return 1;
}

static int check_pure_nash(const nash_game *G, const uint32_t *prof, uint32_t plen) {
  if (!valid_pure(G, prof, plen)) return 0;
  uint32_t tmp[NASH_MAX_PLAYERS];
  for (uint32_t p = 0; p < G->num_players; p++) {
    const nash_rat *base = game_payoff(G, prof, p);
    for (uint32_t q = 0; q < G->num_players; q++) tmp[q] = prof[q];
    for (uint32_t a = 0; a < G->actions[p]; a++) {
      tmp[p] = a;
      if (rat_cmp(game_payoff(G, tmp, p), base) > 0) return 0;
    }
  }
  return 1;
}

static void decode_profile_index(const nash_game *G, uint32_t idx, uint32_t *prof) {
  for (int p = (int)G->num_players - 1; p >= 0; p--) {
    prof[p] = idx % G->actions[p];
    idx /= G->actions[p];
  }
}

static int check_dominant(const nash_game *G, const uint32_t *prof, uint32_t plen) {
  if (!valid_pure(G, prof, plen)) return 0;
  uint32_t tau[NASH_MAX_PLAYERS];
  uint32_t tmp[NASH_MAX_PLAYERS];
  for (uint32_t p = 0; p < G->num_players; p++) {
    for (uint32_t tidx = 0; tidx < G->total_profiles; tidx++) {
      decode_profile_index(G, tidx, tau);
      for (uint32_t q = 0; q < G->num_players; q++) tmp[q] = tau[q];
      tmp[p] = prof[p];
      const nash_rat *cur = game_payoff(G, tmp, p);
      for (uint32_t a = 0; a < G->actions[p]; a++) {
        tmp[p] = a;
        if (rat_cmp(game_payoff(G, tmp, p), cur) > 0) return 0;
      }
    }
  }
  return 1;
}

/* Returns NASH_OK (1 via *ok) or NASH_ERR_OVERFLOW if exact arithmetic overflows 128 bits. */
static int check_mixed_nash(const nash_game *G, uint32_t k,
                            const nash_rat *x, uint32_t xlen,
                            const nash_rat *y, uint32_t ylen,
                            int *ok) {
  *ok = 0;
  if (G->num_players != 2u || k == 0u) return NASH_OK;
  uint32_t n0 = G->actions[0], n1 = G->actions[1];
  if (xlen != n0 || ylen != n1) return NASH_OK;

  /* Check validDist x and supportSize x <= k */
  nash_rat sx;
  rat_set_zero(&sx);
  uint32_t sup_x = 0u;
  for (uint32_t i = 0; i < n0; i++) {
    if (x[i].neg && !rat_is_zero(&x[i])) return NASH_OK;
    if (!rat_is_zero(&x[i])) sup_x++;
    int rc = rat_add(&sx, &sx, &x[i]);
    if (rc != NASH_OK) return rc;
  }
  if (!rat_is_one(&sx) || sup_x > k) return NASH_OK;

  /* Check validDist y and supportSize y <= k */
  nash_rat sy;
  rat_set_zero(&sy);
  uint32_t sup_y = 0u;
  for (uint32_t j = 0; j < n1; j++) {
    if (y[j].neg && !rat_is_zero(&y[j])) return NASH_OK;
    if (!rat_is_zero(&y[j])) sup_y++;
    int rc = rat_add(&sy, &sy, &y[j]);
    if (rc != NASH_OK) return rc;
  }
  if (!rat_is_one(&sy) || sup_y > k) return NASH_OK;

  /* Expected payoffs for player 0 pure actions against y */
  nash_rat u0_pure[NASH_MAX_ACTIONS];
  nash_rat v0;
  rat_set_zero(&v0);
  uint32_t ij[2];
  for (uint32_t i = 0; i < n0; i++) {
    rat_set_zero(&u0_pure[i]);
    ij[0] = i;
    for (uint32_t j = 0; j < n1; j++) {
      ij[1] = j;
      nash_rat term;
      int rc = rat_mul(&term, &y[j], game_payoff(G, ij, 0u));
      if (rc != NASH_OK) return rc;
      rc = rat_add(&u0_pure[i], &u0_pure[i], &term);
      if (rc != NASH_OK) return rc;
    }
    nash_rat wterm;
    int rc = rat_mul(&wterm, &x[i], &u0_pure[i]);
    if (rc != NASH_OK) return rc;
    rc = rat_add(&v0, &v0, &wterm);
    if (rc != NASH_OK) return rc;
  }
  for (uint32_t i = 0; i < n0; i++) {
    int cmp = rat_cmp(&u0_pure[i], &v0);
    if (cmp > 0) return NASH_OK;
    if (!rat_is_zero(&x[i]) && cmp != 0) return NASH_OK;
  }

  /* Expected payoffs for player 1 pure actions against x */
  nash_rat u1_pure[NASH_MAX_ACTIONS];
  nash_rat v1;
  rat_set_zero(&v1);
  for (uint32_t j = 0; j < n1; j++) {
    rat_set_zero(&u1_pure[j]);
    ij[1] = j;
    for (uint32_t i = 0; i < n0; i++) {
      ij[0] = i;
      nash_rat term;
      int rc = rat_mul(&term, &x[i], game_payoff(G, ij, 1u));
      if (rc != NASH_OK) return rc;
      rc = rat_add(&u1_pure[j], &u1_pure[j], &term);
      if (rc != NASH_OK) return rc;
    }
    nash_rat wterm;
    int rc = rat_mul(&wterm, &y[j], &u1_pure[j]);
    if (rc != NASH_OK) return rc;
    rc = rat_add(&v1, &v1, &wterm);
    if (rc != NASH_OK) return rc;
  }
  for (uint32_t j = 0; j < n1; j++) {
    int cmp = rat_cmp(&u1_pure[j], &v1);
    if (cmp > 0) return NASH_OK;
    if (!rat_is_zero(&y[j]) && cmp != 0) return NASH_OK;
  }

  *ok = 1;
  return NASH_OK;
}

/* -------------------------------------------------------------------------- */
/* Untrusted Support-Enumeration Finder (re-checked via check_mixed_nash!)    */
/* -------------------------------------------------------------------------- */

/* Static scratch matrix for Gaussian elimination (up to (NASH_MAX_K+1) x (NASH_MAX_K+2)). */
static nash_rat g_mat[NASH_MAX_K + 1u][NASH_MAX_K + 2u];

static int solve_square_rat(uint32_t m, nash_rat *sol, int *solved) {
  *solved = 0;
  for (uint32_t col = 0; col < m; col++) {
    uint32_t piv = m;
    for (uint32_t r = col; r < m; r++) {
      if (!rat_is_zero(&g_mat[r][col])) { piv = r; break; }
    }
    if (piv == m) return NASH_OK; /* singular */
    if (piv != col) {
      for (uint32_t c = col; c <= m; c++) {
        nash_rat tmp = g_mat[col][c];
        g_mat[col][c] = g_mat[piv][c];
        g_mat[piv][c] = tmp;
      }
    }
    nash_rat pv = g_mat[col][col];
    for (uint32_t c = col; c <= m; c++) {
      int rc = rat_div(&g_mat[col][c], &g_mat[col][c], &pv);
      if (rc != NASH_OK) return rc;
    }
    for (uint32_t r = col + 1u; r < m; r++) {
      nash_rat f = g_mat[r][col];
      if (rat_is_zero(&f)) continue;
      for (uint32_t c = col; c <= m; c++) {
        nash_rat prod;
        int rc = rat_mul(&prod, &f, &g_mat[col][c]);
        if (rc != NASH_OK) return rc;
        rc = rat_sub(&g_mat[r][c], &g_mat[r][c], &prod);
        if (rc != NASH_OK) return rc;
      }
    }
  }
  for (int r = (int)m - 1; r >= 0; r--) {
    nash_rat acc = g_mat[r][m];
    for (uint32_t c = (uint32_t)r + 1u; c < m; c++) {
      nash_rat prod;
      int rc = rat_mul(&prod, &g_mat[r][c], &sol[c]);
      if (rc != NASH_OK) return rc;
      rc = rat_sub(&acc, &acc, &prod);
      if (rc != NASH_OK) return rc;
    }
    sol[r] = acc;
  }
  *solved = 1;
  return NASH_OK;
}

/* Lexicographic next k-subset of {0..n-1}. Returns 1 if advanced, 0 if exhausted. */
static int next_subset(uint32_t *sub, uint32_t k, uint32_t n) {
  for (int i = (int)k - 1; i >= 0; i--) {
    if (sub[i] < n - k + (uint32_t)i) {
      sub[i]++;
      for (uint32_t j = (uint32_t)i + 1u; j < k; j++) {
        sub[j] = sub[j - 1u] + 1u;
      }
      return 1;
    }
  }
  return 0;
}

static int find_mixed_nash(const nash_game *G, uint32_t max_k,
                           nash_rat out_x[NASH_MAX_ACTIONS],
                           nash_rat out_y[NASH_MAX_ACTIONS],
                           int *found) {
  *found = 0;
  if (G->num_players != 2u || max_k == 0u) return NASH_OK;
  uint32_t n0 = G->actions[0], n1 = G->actions[1];
  uint32_t hi = n0 < n1 ? n0 : n1;
  if (max_k < hi) hi = max_k;
  if (hi > NASH_MAX_K) hi = NASH_MAX_K;

  uint32_t s0[NASH_MAX_K], s1[NASH_MAX_K];
  nash_rat solY[NASH_MAX_K + 1u], solX[NASH_MAX_K + 1u];
  nash_rat cand_x[NASH_MAX_ACTIONS], cand_y[NASH_MAX_ACTIONS];
  uint32_t ij[2];

  for (uint32_t sz = 1u; sz <= hi; sz++) {
    for (uint32_t i = 0; i < sz; i++) s0[i] = i;
    do {
      for (uint32_t j = 0; j < sz; j++) s1[j] = j;
      do {
        uint32_t m = sz + 1u;
        /* Build matY: sum_{j in s1} u0(i, j)*y_j - v0 = 0, sum y_j = 1 */
        for (uint32_t r = 0; r < sz; r++) {
          ij[0] = s0[r];
          for (uint32_t c = 0; c < sz; c++) {
            ij[1] = s1[c];
            g_mat[r][c] = *game_payoff(G, ij, 0u);
          }
          rat_set_i32(&g_mat[r][sz], -1);
          rat_set_zero(&g_mat[r][m]);
        }
        for (uint32_t c = 0; c < sz; c++) rat_set_i32(&g_mat[sz][c], 1);
        rat_set_zero(&g_mat[sz][sz]);
        rat_set_i32(&g_mat[sz][m], 1);

        int okY = 0;
        int rc = solve_square_rat(m, solY, &okY);
        if (rc != NASH_OK) return rc;
        if (!okY) continue;

        /* Build matX: sum_{i in s0} u1(i, j)*x_i - v1 = 0, sum x_i = 1 */
        for (uint32_t r = 0; r < sz; r++) {
          ij[1] = s1[r];
          for (uint32_t c = 0; c < sz; c++) {
            ij[0] = s0[c];
            g_mat[r][c] = *game_payoff(G, ij, 1u);
          }
          rat_set_i32(&g_mat[r][sz], -1);
          rat_set_zero(&g_mat[r][m]);
        }
        for (uint32_t c = 0; c < sz; c++) rat_set_i32(&g_mat[sz][c], 1);
        rat_set_zero(&g_mat[sz][sz]);
        rat_set_i32(&g_mat[sz][m], 1);

        int okX = 0;
        rc = solve_square_rat(m, solX, &okX);
        if (rc != NASH_OK) return rc;
        if (!okX) continue;

        /* Expand candidates and RE-CHECK with check_mixed_nash! */
        for (uint32_t i = 0; i < n0; i++) rat_set_zero(&cand_x[i]);
        for (uint32_t j = 0; j < n1; j++) rat_set_zero(&cand_y[j]);
        for (uint32_t i = 0; i < sz; i++) cand_x[s0[i]] = solX[i];
        for (uint32_t j = 0; j < sz; j++) cand_y[s1[j]] = solY[j];

        int verified = 0;
        rc = check_mixed_nash(G, max_k, cand_x, n0, cand_y, n1, &verified);
        if (rc != NASH_OK) return rc;
        if (verified) {
          for (uint32_t i = 0; i < n0; i++) out_x[i] = cand_x[i];
          for (uint32_t j = 0; j < n1; j++) out_y[j] = cand_y[j];
          *found = 1;
          return NASH_OK;
        }
      } while (next_subset(s1, sz, n1));
    } while (next_subset(s0, sz, n0));
  }
  return NASH_OK;
}

/* -------------------------------------------------------------------------- */
/* Top-level packet driver                                                    */
/* -------------------------------------------------------------------------- */

static nash_game g_game;

static void print_hash(const uint8_t d[32]) {
  put_str("hash=");
  for (uint32_t i = 0; i < 32u; i++) put_hex_byte(d[i]);
  nash_putc('\n');
}

static int report_err(int rc) {
  if (rc == NASH_ERR_OVERFLOW) {
    put_str("verdict=REJECT(overflow)\n");
  } else if (rc == NASH_ERR_CAPACITY) {
    put_str("verdict=REJECT(capacity)\n");
  } else {
    put_str("verdict=REJECT(malformed)\n");
  }
  return 2;
}

int nash_run(const uint8_t *buf, uint32_t len) {
  reader rd = { buf, len, 0u };
  uint8_t m0, m1, m2, m3, mode;
  if (rd_u8(&rd, &m0) || rd_u8(&rd, &m1) || rd_u8(&rd, &m2) || rd_u8(&rd, &m3))
    return report_err(NASH_ERR_MALFORMED);
  if (m0 != 'N' || m1 != 'A' || m2 != 'S' || m3 != 'H')
    return report_err(NASH_ERR_MALFORMED);
  if (rd_u8(&rd, &mode) != NASH_OK)
    return report_err(NASH_ERR_MALFORMED);

  int rc = rd_game(&rd, &g_game);
  if (rc != NASH_OK) return report_err(rc);

  uint8_t digest[32];
  hash_game(&g_game, digest);
  print_hash(digest);

  if (mode == NASH_MODE_CHECK) {
    uint8_t stag = 0u, ptag = 0u;
    if (rd_u8(&rd, &stag) != NASH_OK) return report_err(NASH_ERR_MALFORMED);
    uint32_t br_player = 0u, opp_len = 0u, opp[NASH_MAX_PLAYERS];
    uint32_t max_k = 0u;
    if (stag == NASH_STR_BEST_REPLY) {
      if (rd_u32(&rd, &br_player) != NASH_OK || rd_u32(&rd, &opp_len) != NASH_OK)
        return report_err(NASH_ERR_MALFORMED);
      if (opp_len > NASH_MAX_PLAYERS) return report_err(NASH_ERR_CAPACITY);
      for (uint32_t i = 0; i < opp_len; i++) {
        if (rd_u32(&rd, &opp[i]) != NASH_OK) return report_err(NASH_ERR_MALFORMED);
      }
    } else if (stag == NASH_STR_MIXED_NASH) {
      if (rd_u32(&rd, &max_k) != NASH_OK) return report_err(NASH_ERR_MALFORMED);
    } else if (stag != NASH_STR_DOMINANT && stag != NASH_STR_PURE_NASH) {
      return report_err(NASH_ERR_MALFORMED);
    }

    if (rd_u8(&rd, &ptag) != NASH_OK) return report_err(NASH_ERR_MALFORMED);
    if (ptag == NASH_PROF_PURE) {
      uint32_t plen = 0u, prof[NASH_MAX_PLAYERS];
      if (rd_u32(&rd, &plen) != NASH_OK) return report_err(NASH_ERR_MALFORMED);
      if (plen > NASH_MAX_PLAYERS) return report_err(NASH_ERR_CAPACITY);
      for (uint32_t i = 0; i < plen; i++) {
        if (rd_u32(&rd, &prof[i]) != NASH_OK) return report_err(NASH_ERR_MALFORMED);
      }
      int ok = 0;
      if (stag == NASH_STR_BEST_REPLY) {
        ok = check_best_reply(&g_game, prof, plen, br_player, opp, opp_len);
      } else if (stag == NASH_STR_DOMINANT) {
        ok = check_dominant(&g_game, prof, plen);
      } else if (stag == NASH_STR_PURE_NASH) {
        ok = check_pure_nash(&g_game, prof, plen);
      } else {
        ok = 0; /* mixedNash strength with pure profile -> reject */
      }
      if (ok) {
        put_str("verdict=ACCEPT\n");
        return 0;
      } else {
        put_str("verdict=REJECT(not_equilibrium)\n");
        return 1;
      }
    } else if (ptag == NASH_PROF_MIXED) {
      uint32_t xlen = 0u, ylen = 0u;
      nash_rat x[NASH_MAX_ACTIONS], y[NASH_MAX_ACTIONS];
      if (rd_u32(&rd, &xlen) != NASH_OK) return report_err(NASH_ERR_MALFORMED);
      if (xlen > NASH_MAX_ACTIONS) return report_err(NASH_ERR_CAPACITY);
      for (uint32_t i = 0; i < xlen; i++) {
        rc = rd_rat(&rd, &x[i]);
        if (rc != NASH_OK) return report_err(rc);
      }
      if (rd_u32(&rd, &ylen) != NASH_OK) return report_err(NASH_ERR_MALFORMED);
      if (ylen > NASH_MAX_ACTIONS) return report_err(NASH_ERR_CAPACITY);
      for (uint32_t j = 0; j < ylen; j++) {
        rc = rd_rat(&rd, &y[j]);
        if (rc != NASH_OK) return report_err(rc);
      }
      if (stag != NASH_STR_MIXED_NASH) {
        put_str("verdict=REJECT(not_equilibrium)\n");
        return 1;
      }
      int ok = 0;
      rc = check_mixed_nash(&g_game, max_k, x, xlen, y, ylen, &ok);
      if (rc != NASH_OK) return report_err(rc);
      if (ok) {
        put_str("verdict=ACCEPT\n");
        return 0;
      } else {
        put_str("verdict=REJECT(not_equilibrium)\n");
        return 1;
      }
    } else {
      return report_err(NASH_ERR_MALFORMED);
    }
  } else if (mode == NASH_MODE_FIND_PURE) {
    uint32_t prof[NASH_MAX_PLAYERS];
    for (uint32_t idx = 0; idx < g_game.total_profiles; idx++) {
      decode_profile_index(&g_game, idx, prof);
      if (check_pure_nash(&g_game, prof, g_game.num_players)) {
        put_str("found=1\nprofile=");
        for (uint32_t p = 0; p < g_game.num_players; p++) {
          if (p > 0u) nash_putc(',');
          put_u32(prof[p]);
        }
        put_str("\nverdict=ACCEPT\n");
        return 0;
      }
    }
    put_str("found=0\nverdict=NONE\n");
    return 1;
  } else if (mode == NASH_MODE_FIND_MIXED) {
    uint32_t max_k = 0u;
    if (rd_u32(&rd, &max_k) != NASH_OK) return report_err(NASH_ERR_MALFORMED);
    nash_rat out_x[NASH_MAX_ACTIONS], out_y[NASH_MAX_ACTIONS];
    int found = 0;
    rc = find_mixed_nash(&g_game, max_k, out_x, out_y, &found);
    if (rc != NASH_OK) return report_err(rc);
    if (found) {
      put_str("found=1\nx=");
      for (uint32_t i = 0; i < g_game.actions[0]; i++) {
        if (i > 0u) nash_putc(',');
        put_rat(&out_x[i]);
      }
      put_str("\ny=");
      for (uint32_t j = 0; j < g_game.actions[1]; j++) {
        if (j > 0u) nash_putc(',');
        put_rat(&out_y[j]);
      }
      put_str("\nverdict=ACCEPT\n");
      return 0;
    }
    put_str("found=0\nverdict=NONE\n");
    return 1;
  } else {
    return report_err(NASH_ERR_MALFORMED);
  }
}
