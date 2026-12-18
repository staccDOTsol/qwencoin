/* lk_pin.inc: SHA-256 and declaration pins.
 *
 * The kernel computes Nat arithmetic on literals and expands string literals itself, standing in
 * for Nat.add, String.ofList and the rest. That is sound only for the real constants, so a
 * primitive is used only when the file's declaration of it has the pinned digest: the digest of
 * that declaration on the pinned toolchain, embedded in lk_pins.h. (With LKF_TRUST_PRIMS the
 * kernel trusts the names instead, as Lean's kernel and nanoda do.)
 *
 * Pin digest v1 (leanify/lkb.py `pins` computes the same bytes independently):
 *   NS(n)  name: per component root to leaf, 01 len bytes | 02 u32; then 00
 *   LD(l)  = SHA256("L" kind [LD(a) [LD(b)] | NS(param)])
 *   ED(e)  = SHA256("E" kind fields), children by digest: BVAR u32 | SORT LD | CONST NS n LD..
 *            | APP ED ED | LAM/PI ED ED | LET ED ED ED | LITNAT n limbs
 *            | LITSTR len bytes | MDATA len bytes ED | PROJ NS u32 ED
 *            ED is alpha-invariant: binder names, binder info and the let nondep flag are left out.
 *            The kernel ignores them, and lean4export hash-conses with Expr.eqv (alpha-equivalence,
 *            annotations ignored), so which name a shared node carries depends on what else the
 *            file exports: the same Nat.add.match_1 comes out with different binder names in
 *            different closures.
 *   RD(d)  = SHA256("LKP1" kind record-body n dep-digests), the record body serialised field by
 *            field with ED for expressions, and the dep digests the RD of every other record
 *            whose constants the record mentions, sorted and distinct: a pin covers everything
 *            the declaration rests on. Integers are u32 little-endian; digests are 32 bytes. */

typedef struct {
  u32 h[8];
  u32 n;
  u64 len;
  u8 b[64];
} sha_t;

static const u32 sha_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};

static inline u32 ror(u32 x, u32 r) { return x >> r | x << (32 - r); }

static void sha_block(sha_t *s, const u8 *p) {
  u32 w[64];
  for (u32 i = 0; i < 16; i++) w[i] = (u32)p[4 * i] << 24 | (u32)p[4 * i + 1] << 16 | (u32)p[4 * i + 2] << 8 | p[4 * i + 3];
  for (u32 i = 16; i < 64; i++) {
    u32 s0 = ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ (w[i - 15] >> 3);
    u32 s1 = ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  u32 a = s->h[0], b = s->h[1], c = s->h[2], d = s->h[3], e = s->h[4], f = s->h[5], g = s->h[6], h = s->h[7];
  for (u32 i = 0; i < 64; i++) {
    u32 t1 = h + (ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)) + ((e & f) ^ (~e & g)) + sha_k[i] + w[i];
    u32 t2 = (ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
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
static void sha_init(sha_t *s) {
  static const u32 iv[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                            0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
  for (u32 i = 0; i < 8; i++) s->h[i] = iv[i];
  s->n = 0;
  s->len = 0;
}
static void sha_put(sha_t *s, const u8 *p, u32 n) {
  s->len += n;
  while (n) {
    u32 k = 64 - s->n < n ? 64 - s->n : n;
    for (u32 i = 0; i < k; i++) s->b[s->n + i] = p[i];
    s->n += k;
    p += k;
    n -= k;
    if (s->n == 64) {
      sha_block(s, s->b);
      s->n = 0;
    }
  }
}
static void sha_byte(sha_t *s, u32 x) {
  u8 c = (u8)x;
  sha_put(s, &c, 1);
}
static void sha_u32(sha_t *s, u32 x) {
  u8 b[4] = {(u8)x, (u8)(x >> 8), (u8)(x >> 16), (u8)(x >> 24)};
  sha_put(s, b, 4);
}
/* a digest as its 32 bytes (each word big-endian, as SHA-256 writes them) */
static void sha_dig(sha_t *s, const u32 *d) {
  for (u32 i = 0; i < 8; i++) {
    u8 b[4] = {(u8)(d[i] >> 24), (u8)(d[i] >> 16), (u8)(d[i] >> 8), (u8)d[i]};
    sha_put(s, b, 4);
  }
}
static void sha_done(sha_t *s, u32 *out) {
  u64 bits = s->len * 8u;
  u8 pad = 0x80, z = 0;
  sha_put(s, &pad, 1);
  while (s->n != 56) sha_put(s, &z, 1);
  u8 lb[8];
  for (u32 i = 0; i < 8; i++) lb[i] = (u8)(bits >> (56 - 8 * i));
  sha_put(s, lb, 8);
  for (u32 i = 0; i < 8; i++) out[i] = s->h[i];
}

/* ------------------------------------------------------------------ digests */

#include "lk_pins.h"

static void pin_name(sha_t *s, u32 n) {
  u32 comps[128], k = 0;
  while (n && k < 128) {
    comps[k++] = n;
    n = Nm(n)[1];
  }
  for (u32 i = k; i-- > 0;) {
    const u32 *N = Nm(comps[i]);
    if (N[0] == 1) {
      const u32 *S = LST(N[2]);
      sha_byte(s, 1);
      sha_u32(s, S[0]);
      sha_put(s, (const u8 *)(S + 1), S[0]);
    } else {
      sha_byte(s, 2);
      sha_u32(s, N[2]);
    }
  }
  sha_byte(s, 0);
}
static void pin_names(sha_t *s, u32 lst) {
  const u32 *L = LST(lst);
  sha_u32(s, L[0]);
  for (u32 i = 0; i < L[0]; i++) pin_name(s, L[1 + i]);
}

static const u32 *pin_level(u32 l) {
  u32 *d = K.pld + 8 * l;
  if (K.pls[l / 32u] >> (l % 32u) & 1u) return d;
  const u32 *L = Lv(l);
  sha_t s;
  sha_init(&s);
  sha_byte(&s, 'L');
  sha_byte(&s, L[0]);
  switch (L[0]) {
  case L_SUCC: sha_dig(&s, pin_level(L[1])); break;
  case L_MAX:
  case L_IMAX:
    sha_dig(&s, pin_level(L[1]));
    sha_dig(&s, pin_level(L[2]));
    break;
  case L_PARAM: pin_name(&s, L[1]); break;
  default: break;
  }
  sha_done(&s, d);
  K.pls[l / 32u] |= 1u << (l % 32u);
  return d;
}

static const u32 *pin_expr(u32 e) {
  u32 *d = K.ped + 8 * e;
  if (K.pes[e / 32u] >> (e % 32u) & 1u) return d;
  const u32 *X = E(e);
  u32 k = X[0] & 15u;
  sha_t s;
  sha_init(&s);
  sha_byte(&s, 'E');
  sha_byte(&s, k);
  switch (k) {
  case BVAR: sha_u32(&s, X[1]); break;
  case SORT: sha_dig(&s, pin_level(X[1])); break;
  case CONST: {
    pin_name(&s, X[1]);
    const u32 *L = LST(X[2]);
    sha_u32(&s, L[0]);
    for (u32 i = 0; i < L[0]; i++) sha_dig(&s, pin_level(L[1 + i]));
    break;
  }
  case APP:
    sha_dig(&s, pin_expr(X[1]));
    sha_dig(&s, pin_expr(X[2]));
    break;
  case LAM:
  case PI: /* no binder name or binder info: see the header */
    sha_dig(&s, pin_expr(X[2]));
    sha_dig(&s, pin_expr(X[3]));
    break;
  case LET: /* no binder name or nondep flag */
    sha_dig(&s, pin_expr(X[2]));
    sha_dig(&s, pin_expr(X[3]));
    sha_dig(&s, pin_expr(X[4]));
    break;
  case LITNAT: {
    const u32 *N = LST(X[1]);
    sha_u32(&s, N[0]);
    for (u32 i = 0; i < N[0]; i++) sha_u32(&s, N[1 + i]);
    break;
  }
  case LITSTR: {
    const u32 *S = LST(X[1]);
    sha_u32(&s, S[0]);
    sha_put(&s, (const u8 *)(S + 1), S[0]);
    break;
  }
  case MDATA: {
    const u32 *S = LST(X[2]);
    sha_u32(&s, S[0]);
    sha_put(&s, (const u8 *)(S + 1), S[0]);
    sha_dig(&s, pin_expr(X[1]));
    break;
  }
  default:
    pin_name(&s, X[1]);
    sha_u32(&s, X[2]);
    sha_dig(&s, pin_expr(X[3]));
  }
  sha_done(&s, d);
  K.pes[e / 32u] |= 1u << (e % 32u);
  return d;
}

/* the expressions of record d */
static u32 rec_exprs(const u32 *R, u32 *out) {
  u32 n = 0;
  switch (R[0]) {
  case D_AXIOM:
  case D_QUOT: out[n++] = R[3]; break;
  case D_DEF:
  case D_THM:
  case D_OPAQUE:
    out[n++] = R[3];
    out[n++] = R[4];
    break;
  default: {
    u32 nt = R[1], nc = R[2], nr = R[3];
    const u32 *T = R + 4, *C = T + 9 * nt, *Q = C + 8 * nc;
    for (u32 i = 0; i < nt; i++) out[n++] = T[9 * i + 2];
    for (u32 i = 0; i < nc; i++) out[n++] = C[8 * i + 2];
    for (u32 i = 0; i < nr; i++) {
      out[n++] = Q[10 * i + 2];
      const u32 *L = LST(Q[10 * i + 8]);
      for (u32 r = 0; r < L[0]; r += 3) out[n++] = L[3 + r];
    }
  }
  }
  return n;
}
static u32 rec_nexprs(const u32 *R) {
  if (R[0] != D_IND) return R[0] == D_AXIOM || R[0] == D_QUOT ? 1 : 2;
  u32 nt = R[1], nc = R[2], nr = R[3], n = nt + nc + nr;
  const u32 *Q = R + 4 + 9 * nt + 8 * nc;
  for (u32 i = 0; i < nr; i++) n += LST(Q[10 * i + 8])[0] / 3u;
  return n;
}

static int dig_lt(const u32 *a, const u32 *b) {
  for (u32 i = 0; i < 8; i++)
    if (a[i] != b[i]) return a[i] < b[i];
  return 0;
}

/* RD(d); records already being digested (mutual blocks) are left out of the dependencies */
static const u32 *pin_record(u32 d) {
  u32 *dig = K.prd + 8 * d;
  if (K.prs[d] == 2) return dig;
  K.prs[d] = 1;
  const u32 *R = drec(d);
  u32 nx = rec_nexprs(R), *xs = abal(nx);
  rec_exprs(R, xs);
  /* the records this one mentions */
  stamp_next();
  u32 base = K.sp, *deps = abal(0), nd = 0;
  for (u32 i = 0; i < nx; i++) {
    spush(xs[i]);
    while (K.sp > base) {
      u32 x = K.stk[--K.sp];
      if (K.stamp[x] == K.stampv) continue;
      K.stamp[x] = K.stampv;
      const u32 *X = E(x);
      switch (X[0] & 15u) {
      case CONST: {
        u32 r = ENV(X[1])[3];
        if (r && r - 1 != d && K.prs[r - 1] != 1 && !(K.prd_mark[(r - 1) / 32u] >> ((r - 1) % 32u) & 1u)) {
          K.prd_mark[(r - 1) / 32u] |= 1u << ((r - 1) % 32u);
          abal(1);
          deps[nd++] = r - 1;
        }
        break;
      }
      case APP:
        spush(X[1]);
        spush(X[2]);
        break;
      case LAM:
      case PI:
        spush(X[2]);
        spush(X[3]);
        break;
      case LET:
        spush(X[2]);
        spush(X[3]);
        spush(X[4]);
        break;
      case MDATA: spush(X[1]); break;
      case PROJ: spush(X[3]); break;
      default: break;
      }
    }
  }
  for (u32 i = 0; i < nd; i++) K.prd_mark[deps[i] / 32u] &= ~(1u << (deps[i] % 32u));
  /* their digests, sorted and distinct */
  u32 *dv = abal(8 * nd + 1);
  for (u32 i = 0; i < nd; i++) {
    const u32 *x = pin_record(deps[i]);
    for (u32 j = 0; j < 8; j++) dv[8 * i + j] = x[j];
  }
  for (u32 i = 1; i < nd; i++)
    for (u32 j = i; j > 0 && dig_lt(dv + 8 * j, dv + 8 * (j - 1)); j--)
      for (u32 w = 0; w < 8; w++) {
        u32 t = dv[8 * j + w];
        dv[8 * j + w] = dv[8 * (j - 1) + w];
        dv[8 * (j - 1) + w] = t;
      }
  sha_t s;
  sha_init(&s);
  sha_put(&s, (const u8 *)"LKP1", 4);
  sha_byte(&s, R[0]);
  switch (R[0]) {
  case D_AXIOM:
    pin_name(&s, R[1]);
    pin_names(&s, R[2]);
    sha_dig(&s, pin_expr(R[3]));
    sha_byte(&s, R[4]);
    break;
  case D_DEF:
    pin_name(&s, R[1]);
    pin_names(&s, R[2]);
    sha_dig(&s, pin_expr(R[3]));
    sha_dig(&s, pin_expr(R[4]));
    sha_byte(&s, R[5]);
    sha_u32(&s, R[6]);
    sha_byte(&s, R[7]);
    pin_names(&s, R[8]);
    break;
  case D_THM:
    pin_name(&s, R[1]);
    pin_names(&s, R[2]);
    sha_dig(&s, pin_expr(R[3]));
    sha_dig(&s, pin_expr(R[4]));
    pin_names(&s, R[5]);
    break;
  case D_OPAQUE:
    pin_name(&s, R[1]);
    pin_names(&s, R[2]);
    sha_dig(&s, pin_expr(R[3]));
    sha_dig(&s, pin_expr(R[4]));
    sha_byte(&s, R[5]);
    pin_names(&s, R[6]);
    break;
  case D_QUOT:
    pin_name(&s, R[1]);
    pin_names(&s, R[2]);
    sha_dig(&s, pin_expr(R[3]));
    sha_byte(&s, R[4]);
    break;
  default: {
    u32 nt = R[1], nc = R[2], nr = R[3];
    const u32 *T = R + 4, *C = T + 9 * nt, *Q = C + 8 * nc;
    sha_u32(&s, nt);
    sha_u32(&s, nc);
    sha_u32(&s, nr);
    for (u32 i = 0; i < nt; i++, T += 9) {
      pin_name(&s, T[0]);
      pin_names(&s, T[1]);
      sha_dig(&s, pin_expr(T[2]));
      sha_u32(&s, T[3]);
      sha_u32(&s, T[4]);
      pin_names(&s, T[5]);
      pin_names(&s, T[6]);
      sha_u32(&s, T[7]);
      sha_byte(&s, T[8]);
    }
    for (u32 i = 0; i < nc; i++, C += 8) {
      pin_name(&s, C[0]);
      pin_names(&s, C[1]);
      sha_dig(&s, pin_expr(C[2]));
      pin_name(&s, C[3]);
      sha_u32(&s, C[4]);
      sha_u32(&s, C[5]);
      sha_u32(&s, C[6]);
      sha_byte(&s, C[7]);
    }
    for (u32 i = 0; i < nr; i++, Q += 10) {
      pin_name(&s, Q[0]);
      pin_names(&s, Q[1]);
      sha_dig(&s, pin_expr(Q[2]));
      pin_names(&s, Q[3]);
      for (u32 j = 4; j < 8; j++) sha_u32(&s, Q[j]);
      const u32 *L = LST(Q[8]);
      sha_u32(&s, L[0] / 3u);
      for (u32 r = 0; r < L[0]; r += 3) {
        pin_name(&s, L[1 + r]);
        sha_u32(&s, L[2 + r]);
        sha_dig(&s, pin_expr(L[3 + r]));
      }
      sha_byte(&s, Q[9]);
    }
  }
  }
  /* dependencies, distinct */
  u32 ndist = 0;
  for (u32 i = 0; i < nd; i++)
    if (!i || dig_lt(dv + 8 * (i - 1), dv + 8 * i)) ndist++;
  sha_u32(&s, ndist);
  for (u32 i = 0; i < nd; i++)
    if (!i || dig_lt(dv + 8 * (i - 1), dv + 8 * i)) sha_dig(&s, dv + 8 * i);
  sha_done(&s, dig);
  K.prs[d] = 2;
  return dig;
}

/* after record d is accepted: pin every primitive it declares whose digest is the pinned one */
static void pin_check(u32 d) {
  for (u32 b = 0; b < NB; b++) {
    u32 n = K.B[b];
    if (n == NONE || ENV(n)[3] != d + 1 || !pin_tab[b].on) continue;
    const u32 *dg = pin_record(d);
    u32 eq = 1;
    for (u32 i = 0; i < 8; i++) eq &= dg[i] == pin_tab[b].d[i];
    if (eq) ENV(n)[0] |= F_PIN_OK;
  }
}
