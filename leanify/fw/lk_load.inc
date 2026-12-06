/* lk_load.inc: LKB validation and the working-memory layout.
 *
 * Nothing in the file is taken on trust. Counts and offsets are checked against each other, every
 * index is bounds-checked and children come before parents, encodings are canonical (zero string
 * padding, no high zero limb), names are unique, and every level's and expression's metadata word
 * and structural hash are recomputed and must match exactly. A malformed LKB is refused whole,
 * before any declaration is looked at. */

static const u32 *drec(u32 d) { return K.fb + (K.fd[d] >> 2); }
static void stamp_next(void) {
  if (++K.stampv == 0) {
    lk_zero(K.stamp, K.nE);
    K.stampv = 1;
  }
}

#define LCHK(c)                                                                                                      \
  do {                                                                                                               \
    if (!(c)) return -1;                                                                                             \
  } while (0)

static const char *const bnames[NB] = {
    "Nat",       "Nat.zero",   "Nat.succ",       "Nat.add",       "Nat.sub",      "Nat.mul",       "Nat.div",
    "Nat.mod",   "Nat.gcd",    "Nat.beq",        "Nat.ble",       "Nat.land",     "Nat.lor",       "Nat.xor",
    "Nat.shiftLeft", "Nat.shiftRight", "Nat.pow", "Bool",         "Bool.true",    "Bool.false",    "String",
    "String.ofList", "Char",   "Char.ofNat",     "List",          "List.nil",     "List.cons",     "Eq",
    "Eq.refl",   "Quot",       "Quot.mk",        "Quot.lift",     "Quot.ind",     "eagerReduce"};

/* the blob words [off, off + n), or 0 */
static const u32 *blob_at(u32 off, u32 n) {
  if ((off & 3u) || off >= 0x80000000u) return 0;
  u32 w = off >> 2;
  if (w > K.fbw || n > K.fbw - w) return 0;
  return K.fb + w;
}
/* {n, items} */
static const u32 *blob_list(u32 off) {
  const u32 *p = blob_at(off, 1);
  if (!p || p[0] >= K.fbw || !blob_at(off, 1 + p[0])) return 0;
  return p;
}
/* {len, bytes}, zero padding */
static const u32 *blob_str(u32 off) {
  const u32 *p = blob_at(off, 1);
  if (!p || p[0] / 4u >= K.fbw) return 0;
  u32 nw = (p[0] + 3u) / 4u;
  if (!blob_at(off, 1 + nw)) return 0;
  if ((p[0] & 3u) && (p[nw] >> (8u * (p[0] & 3u)))) return 0;
  return p;
}
/* {nlimbs, limbs}, canonical */
static const u32 *blob_nat(u32 off) {
  const u32 *p = blob_list(off);
  if (!p || (p[0] && !p[p[0]])) return 0;
  return p;
}
/* a list of name ids */
static int blob_names(u32 off) {
  const u32 *p = blob_list(off);
  if (!p) return 0;
  for (u32 i = 0; i < p[0]; i++)
    if (p[1 + i] >= K.nN) return 0;
  return 1;
}
static int strs_eq(u32 a, u32 b) {
  const u32 *A = LST(a), *B = LST(b);
  if (A[0] != B[0]) return 0;
  for (u32 i = 0; i < (A[0] + 3u) / 4u; i++)
    if (A[1 + i] != B[1 + i]) return 0;
  return 1;
}

static int load_names(void) {
  const u32 *Z = K.fn;
  LCHK(Z[0] == 0 && Z[1] == 0 && Z[2] == 0);
  for (u32 i = 1; i < K.nN; i++) {
    const u32 *N = K.fn + 3 * i;
    u32 h;
    LCHK(N[1] < i);
    if (N[0] == 1) {
      const u32 *S = blob_str(N[2]);
      LCHK(S);
      h = name_key(1, N[1], bytes_hash((const u8 *)(S + 1), S[0]));
    } else {
      LCHK(N[0] == 2);
      h = name_key(2, N[1], N[2]);
    }
    for (u32 j = h & K.nhmask;; j = (j + 1) & K.nhmask) {
      u32 x = K.nht[j];
      if (x == NONE) {
        K.nht[j] = i;
        break;
      }
      const u32 *X = Nm(x);
      LCHK(!(X[0] == N[0] && X[1] == N[1] && (N[0] == 2 ? X[2] == N[2] : strs_eq(X[2], N[2]))));
    }
  }
  return 0;
}

static int load_levels(void) {
  const u32 *Z = K.fl;
  LCHK(Z[0] == L_ZERO && Z[1] == 0 && Z[2] == 0 && Z[3] == lvl_hash(L_ZERO, 0, 0));
  for (u32 i = 1; i < K.nL; i++) {
    const u32 *L = K.fl + 4 * i;
    u32 k = L[0], a = L[1], b = L[2];
    switch (k) {
    case L_SUCC: LCHK(a < i && b == 0); break;
    case L_MAX:
    case L_IMAX: LCHK(a < i && b < i); break;
    case L_PARAM: LCHK(a < K.nN && b == 0); break;
    default: return -1;
    }
    LCHK(L[3] == lvl_hash(k, a, b));
    K.lhc[mix(mix(k * 0x51ED27u, a), b) & K.lhmask] = i;
  }
  return 0;
}

static int load_exprs(void) {
  for (u32 i = 0; i < K.nE; i++) {
    const u32 *X = K.fe + 6 * i;
    u32 w0 = X[0], k = w0 & 15u, a = X[1], b = X[2], c = X[3], d = X[4], m, h;
    switch (k) {
    case BVAR:
      LCHK(a < LBR_MAX - 1 && !b && !c && !d);
      m = META(BVAR, 0, 0, 0, 0, a + 1);
      h = mix(0x4530u, a);
      break;
    case SORT:
      LCHK(a < K.nL && !b && !c && !d);
      m = META(SORT, 0, lhasp(a), 0, 0, 0);
      h = mix(0x4531u, Lv(a)[3]);
      break;
    case CONST: {
      LCHK(a < K.nN && !d);
      const u32 *L = blob_list(b);
      LCHK(L && L[0] == c);
      u32 lp = 0;
      h = mix(0x4532u, a);
      for (u32 j = 0; j < L[0]; j++) {
        LCHK(L[1 + j] < K.nL);
        h = mix(h, Lv(L[1 + j])[3]);
        lp |= (u32)lhasp(L[1 + j]);
      }
      m = META(CONST, 0, lp, 0, 0, 0);
      break;
    }
    case APP: {
      LCHK(a < i && b < i && !c && !d);
      const u32 *F = E(a), *A = E(b);
      u32 o = F[0] | A[0];
      m = META(APP, 0, (o >> 6) & 1u, 0, 0, umax(F[0] >> 9, A[0] >> 9));
      h = mix(mix(0x4533u, F[5]), A[5]);
      break;
    }
    case LAM:
    case PI: {
      LCHK(a < K.nN && b < i && c < i && !d);
      const u32 *T = E(b), *B = E(c);
      u32 o = T[0] | B[0], bl = B[0] >> 9;
      m = META(k, (w0 >> 4) & 3u, (o >> 6) & 1u, 0, 0, umax(T[0] >> 9, bl ? bl - 1 : 0));
      h = mix(mix(0x4530u + k, T[5]), B[5]);
      break;
    }
    case LET: {
      LCHK(a < K.nN && b < i && c < i && d < i);
      const u32 *T = E(b), *V = E(c), *B = E(d);
      u32 o = T[0] | V[0] | B[0], bl = B[0] >> 9;
      m = META(LET, 0, (o >> 6) & 1u, (w0 >> 7) & 1u, 0, umax(umax(T[0] >> 9, V[0] >> 9), bl ? bl - 1 : 0));
      h = mix(mix(mix(0x4536u, T[5]), V[5]), B[5]);
      break;
    }
    case LITNAT: {
      const u32 *N = blob_nat(a);
      LCHK(N && !b && !c && !d);
      m = META(LITNAT, 0, 0, 0, 0, 0);
      h = nat_hash(N);
      break;
    }
    case LITSTR: {
      const u32 *S = blob_str(a);
      LCHK(S && !b && !c && !d);
      m = META(LITSTR, 0, 0, 0, 0, 0);
      h = str_hash(S);
      break;
    }
    case MDATA:
      LCHK(a < i && blob_str(b) && !c && !d);
      m = (E(a)[0] & ~15u & ~0x30u & ~0x80u) | MDATA;
      h = mix(0x4539u, E(a)[5]);
      break;
    case PROJ:
      LCHK(a < K.nN && c < i && !d);
      m = (E(c)[0] & ~15u & ~0x30u & ~0x80u) | PROJ;
      h = mix(mix(mix(0x453Au, a), b), E(c)[5]);
      break;
    default: return -1;
    }
    LCHK(w0 == m && X[5] == h);
  }
  return 0;
}

/* the names a record declares, in record order; returns the count */
static u32 decl_names(const u32 *R, u32 *out) {
  if (R[0] != D_IND) {
    out[0] = R[1];
    return 1;
  }
  u32 nt = R[1], nc = R[2], nr = R[3], n = 0;
  const u32 *T = R + 4, *C = T + 9 * nt, *Q = C + 8 * nc;
  for (u32 i = 0; i < nt; i++) out[n++] = T[9 * i];
  for (u32 i = 0; i < nc; i++) out[n++] = C[8 * i];
  for (u32 i = 0; i < nr; i++) out[n++] = Q[10 * i];
  return n;
}

static int load_decls(void) {
  for (u32 j = 0; j < K.nD; j++) {
    u32 off = K.fd[j];
    const u32 *R = blob_at(off, 1);
    LCHK(R);
    switch (R[0]) {
    case D_AXIOM:
      LCHK(blob_at(off, 5));
      LCHK(R[1] < K.nN && blob_names(R[2]) && R[3] < K.nE && R[4] <= 1);
      break;
    case D_DEF:
      LCHK(blob_at(off, 9));
      LCHK(R[1] < K.nN && blob_names(R[2]) && R[3] < K.nE && R[4] < K.nE && R[5] <= 2 && (R[5] == 2 || !R[6]) &&
           R[7] <= 2 && blob_names(R[8]));
      break;
    case D_THM:
      LCHK(blob_at(off, 6));
      LCHK(R[1] < K.nN && blob_names(R[2]) && R[3] < K.nE && R[4] < K.nE && blob_names(R[5]));
      break;
    case D_OPAQUE:
      LCHK(blob_at(off, 7));
      LCHK(R[1] < K.nN && blob_names(R[2]) && R[3] < K.nE && R[4] < K.nE && R[5] <= 1 && blob_names(R[6]));
      break;
    case D_QUOT:
      LCHK(blob_at(off, 5));
      LCHK(R[1] < K.nN && blob_names(R[2]) && R[3] < K.nE && R[4] <= 3);
      break;
    case D_IND: {
      LCHK(blob_at(off, 4));
      u32 nt = R[1], nc = R[2], nr = R[3];
      LCHK(nt <= MAXT && nc <= MAXC && nr <= MAXT);
      LCHK(blob_at(off, 4 + 9 * nt + 8 * nc + 10 * nr));
      const u32 *T = R + 4, *C = T + 9 * nt, *Q = C + 8 * nc;
      for (u32 i = 0; i < nt; i++, T += 9)
        LCHK(T[0] < K.nN && blob_names(T[1]) && T[2] < K.nE && blob_names(T[5]) && blob_names(T[6]) && T[8] < 8);
      for (u32 i = 0; i < nc; i++, C += 8) LCHK(C[0] < K.nN && blob_names(C[1]) && C[2] < K.nE && C[3] < K.nN && C[7] <= 1);
      for (u32 i = 0; i < nr; i++, Q += 10) {
        LCHK(Q[0] < K.nN && blob_names(Q[1]) && Q[2] < K.nE && blob_names(Q[3]) && Q[9] < 4);
        const u32 *L = blob_list(Q[8]);
        LCHK(L && L[0] % 3u == 0);
        for (u32 r = 0; r < L[0]; r += 3) LCHK(L[1 + r] < K.nN && L[3 + r] < K.nE);
      }
      break;
    }
    default: return -1;
    }
  }
  return 0;
}

/* does the record admit itself (an axiom, or unsafe/partial: accepted without a derivation)? */
static int self_admits(const u32 *R) {
  switch (R[0]) {
  case D_AXIOM: return 1;
  case D_DEF: return R[7] != SAFE;
  case D_OPAQUE: return R[5] != 0;
  case D_IND: return R[1] && ((R[4 + 8] >> 1) & 1u);
  default: return 0;
  }
}

static u32 pow2_at_least(u64 n) {
  u32 p = 1;
  while (p < n && p < 0x40000000u) p <<= 1;
  return p;
}

/* The file is hash-consed: no two level records and no two expression records are equal (names
 * are checked as they load). Children compare by index, which is enough once the children are
 * themselves unique, so records are entered in index order. Literals and lists compare by their
 * words: the loader has made them canonical. The free arena is the scratch table. */
static int words_eq(const u32 *a, const u32 *b, u32 n) {
  for (u32 i = 0; i < n; i++)
    if (a[i] != b[i]) return 0;
  return 1;
}
static int expr_same(u32 i, u32 j) {
  const u32 *X = K.fe + 6 * i, *Y = K.fe + 6 * j;
  if (X[0] != Y[0] || X[5] != Y[5]) return 0;
  switch (X[0] & 15u) {
  case CONST: {
    const u32 *A = blob_list(X[2]), *B = blob_list(Y[2]);
    return X[1] == Y[1] && A[0] == B[0] && words_eq(A + 1, B + 1, A[0]);
  }
  case LITNAT: {
    const u32 *A = blob_nat(X[1]), *B = blob_nat(Y[1]);
    return A[0] == B[0] && words_eq(A + 1, B + 1, A[0]);
  }
  case LITSTR: {
    const u32 *A = blob_str(X[1]), *B = blob_str(Y[1]);
    return A[0] == B[0] && words_eq(A + 1, B + 1, (A[0] + 3u) / 4u);
  }
  case MDATA: {
    const u32 *A = blob_str(X[2]), *B = blob_str(Y[2]);
    return X[1] == Y[1] && A[0] == B[0] && words_eq(A + 1, B + 1, (A[0] + 3u) / 4u);
  }
  default: return X[1] == Y[1] && X[2] == Y[2] && X[3] == Y[3] && X[4] == Y[4];
  }
}
static int hash_consed(void) {
  u32 n = K.nE > K.nL ? K.nE : K.nL, T = pow2_at_least(2u * (u64)n), *H = K.ab;
  LCHK(T <= K.abcap);
  lk_fill(H, T, NONE);
  for (u32 i = 1; i < K.nL; i++) {
    const u32 *A = K.fl + 4 * i;
    for (u32 s = A[3] & (T - 1);; s = (s + 1) & (T - 1)) {
      if (H[s] == NONE) {
        H[s] = i;
        break;
      }
      const u32 *B = K.fl + 4 * H[s];
      LCHK(!(A[0] == B[0] && A[1] == B[1] && A[2] == B[2]));
    }
  }
  lk_fill(H, T, NONE);
  for (u32 i = 0; i < K.nE; i++)
    for (u32 s = K.fe[6 * i + 5] & (T - 1);; s = (s + 1) & (T - 1)) {
      if (H[s] == NONE) {
        H[s] = i;
        break;
      }
      LCHK(!expr_same(i, H[s]));
    }
  return 0;
}

/* validate the LKB and lay out working memory; -1 if either is impossible */
static int load(const lk_config *c) {
  const u32 *f = c->lkb;
  u32 fw = c->lkb_words;
  LCHK(f && fw >= 16 && f[0] == LKB_MAGIC && f[1] == LKB_VERSION);
  u32 s = 0;
  for (u32 i = 0; i < 15; i++) s += f[i];
  LCHK(s == f[15]);
  u32 nN = f[2], nL = f[3], nE = f[4], nD = f[5];
  LCHK(nN >= 1 && nL >= 1 && nN < 0x40000000u && nL < 0x40000000u && nE < 0x40000000u && nD < 0x40000000u);
  LCHK(f[6] == 64);
  LCHK((u64)f[7] == 64u + 12u * (u64)nN);
  LCHK((u64)f[8] == (u64)f[7] + 16u * (u64)nL);
  LCHK((u64)f[9] == (u64)f[8] + 24u * (u64)nE);
  LCHK((u64)f[10] == (u64)f[9] + 4u * (u64)nD);
  LCHK(!(f[11] & 3u) && (u64)f[12] == (u64)f[10] + f[11] && (u64)f[12] <= 4u * (u64)fw && f[11] < 0x80000000u);
  K.f = f;
  K.fw = fw;
  K.nN = nN;
  K.nL = nL;
  K.nE = nE;
  K.nD = nD;
  K.fn = f + 16;
  K.fl = f + f[7] / 4;
  K.fe = f + f[8] / 4;
  K.fd = f + f[9] / 4;
  K.fb = f + f[10] / 4;
  K.fbw = f[11] / 4;

  /* working memory, first part */
  u32 *m = c->mem, mw = c->mem_words, at = PERS0;
  LCHK(m && mw < 0x80000000u && mw > PERS0);
  LCHK(c->cache_bits <= 24 && c->hc_bits <= 26 && c->memo_bits <= 26);
#define TAKE(dst, n)                                                                                                   \
  do {                                                                                                               \
    u64 nn_ = (u64)(n);                                                                                              \
    LCHK(nn_ <= (u64)(mw - at));                                                                                     \
    (dst) = m + at;                                                                                                  \
    at += (u32)nn_;                                                                                                  \
  } while (0)
  lk_zero(m, PERS0);
  m[1] = 1; /* lz = [zero] */
  m[3] = 1; /* one = {1 limb, 1} */
  m[4] = 1;
  K.m = m;
  K.mw = mw;
  K.nil = ABIT | 0u;
  K.lz = ABIT | 1u;
  K.one = ABIT | 3u;
  TAKE(K.env, ((u64)nN + AUXN) * ENVW);
  lk_zero(K.env, (nN + AUXN) * ENVW);
  u32 hs = pow2_at_least(2u * (u64)nN);
  TAKE(K.nht, hs);
  lk_fill(K.nht, hs, NONE);
  K.nhmask = hs - 1;
  u32 hc = 1u << c->hc_bits;
  TAKE(K.lhc, hc);
  lk_fill(K.lhc, hc, NONE);
  K.lhmask = hc - 1;

  if (load_names() || load_levels() || load_exprs() || load_decls()) return -1;

  /* builtins, pre-index of declared names, axiom ordinals */
  for (u32 b = 0; b < NB; b++) K.B[b] = name_path(bnames[b]);
  TAKE(K.dstat, nD);
  lk_zero(K.dstat, nD);
  TAKE(K.axo, nD);
  K.nax = 0;
  u32 buf[1];
  for (u32 j = 0; j < nD; j++) {
    const u32 *R = K.fb + (K.fd[j] >> 2);
    K.axo[j] = self_admits(R) ? K.nax++ : NONE;
    if (R[0] == D_IND) {
      u32 nt = R[1], nc = R[2], nr = R[3];
      const u32 *T = R + 4, *C = T + 9 * nt, *Q = C + 8 * nc;
      for (u32 i = 0; i < nt; i++)
        if (!ENV(T[9 * i])[2]) ENV(T[9 * i])[2] = j + 1;
      for (u32 i = 0; i < nc; i++)
        if (!ENV(C[8 * i])[2]) ENV(C[8 * i])[2] = j + 1;
      for (u32 i = 0; i < nr; i++)
        if (!ENV(Q[10 * i])[2]) ENV(Q[10 * i])[2] = j + 1;
    } else {
      decl_names(R, buf);
      if (!ENV(buf[0])[2]) ENV(buf[0])[2] = j + 1;
    }
  }
  K.axw = (K.nax + 31u) / 32u;
  TAKE(K.axs, (u64)nD * K.axw);
  lk_zero(K.axs, nD * K.axw);
  TAKE(K.axlist, K.nax);
  for (u32 j = 0; j < nD; j++)
    if (K.axo[j] != NONE) {
      const u32 *R = K.fb + (K.fd[j] >> 2);
      K.axlist[K.axo[j]] = R[0] == D_IND ? R[4] : R[1];
    }
  TAKE(K.undo, 7u * UNDO_CAP);
  K.nundo = 0;
  TAKE(K.stamp, nE);
  lk_zero(K.stamp, nE);
  K.stampv = 0;

  /* caches */
  u32 ce = 1u << c->cache_bits;
  TAKE(K.cache, (u64)NCACHE * ce * 4u);
  lk_zero(K.cache, NCACHE * ce * 4u);
  K.cmask = ce - 1;
  TAKE(K.ehc, hc);
  lk_fill(K.ehc, hc, NONE);
  K.ehmask = hc - 1;
  TAKE(K.lshc, hc);
  lk_fill(K.lshc, hc, NONE);
  K.lsmask = hc - 1;
  u32 me = 1u << c->memo_bits;
  TAKE(K.memo, (u64)me * 4u);
  lk_zero(K.memo, me * 4u);
  K.memask = me - 1;
  K.epoch = 0;
  K.gen = 0;

  /* pins: digests are kept for the whole run */
  K.pins_on = !(c->flags & LKF_TRUST_PRIMS) || (c->flags & LKF_PRINT_PINS);
  if (K.pins_on) {
    TAKE(K.pld, 8u * (u64)nL);
    TAKE(K.pls, nL / 32u + 1);
    lk_zero(K.pls, nL / 32u + 1);
    TAKE(K.ped, 8u * (u64)nE);
    TAKE(K.pes, nE / 32u + 1);
    lk_zero(K.pes, nE / 32u + 1);
    TAKE(K.prd, 8u * (u64)nD);
    TAKE(K.prs, nD);
    lk_zero(K.prs, nD);
    TAKE(K.prd_mark, nD / 32u + 1);
    lk_zero(K.prd_mark, nD / 32u + 1);
  }

  /* per-declaration arena: fresh names, stacks, levels, expressions, lists and records */
  TAKE(K.an, 3u * AUXN);
  u32 R = mw - at;
  LCHK(R >= 4096);
  TAKE(K.stk, R / 16);
  K.stkcap = R / 16;
  TAKE(K.stk2, R / 32);
  K.stk2cap = R / 32;
  u32 nl = R / 64;
  TAKE(K.al, 4u * nl);
  K.alcap = nl;
  u32 ne = R / 16;
  TAKE(K.ae, 6u * ne);
  K.aecap = ne;
  LCHK((u64)nE + ne < NONE && (u64)nL + nl < NONE);
  K.ab = m + at;
  K.abcap = mw - at;
#undef TAKE
  return hash_consed();
}
