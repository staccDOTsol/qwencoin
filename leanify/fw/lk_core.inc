/* lk_core.inc: universe levels, expression construction, substitution traversals, natural numbers. */

/* ================================================================== levels
 * A level is 4 words: kind, a, b, structural hash. Ids below nL are the file's; above, the arena's.
 * Arena levels are hash-consed through a lossy table (a miss only costs sharing). */

static u32 lvl_hash(u32 k, u32 a, u32 b) {
  switch (k) {
  case L_ZERO: return mix(0x4C30u, 0);
  case L_SUCC: return mix(0x4C31u, Lv(a)[3]);
  case L_PARAM: return mix(0x4C34u, a);
  default: return mix(mix(0x4C30u + k, Lv(a)[3]), Lv(b)[3]);
  }
}

static u32 lvl_mk(u32 k, u32 a, u32 b) {
  if (k == L_ZERO) return 0;
  u32 *s = &K.lhc[mix(mix(k * 0x51ED27u, a), b) & K.lhmask];
  u32 x = *s;
  if (x < K.nL + K.aln) {
    const u32 *L = Lv(x);
    if (L[0] == k && L[1] == a && L[2] == b) return x;
  }
  if (K.aln >= K.alcap) reject("resource", NONE);
  u32 *L = K.al + 4 * K.aln;
  L[0] = k;
  L[1] = a;
  L[2] = b;
  L[3] = lvl_hash(k, a, b);
  x = K.nL + K.aln++;
  *s = x;
  return x;
}

static u32 lsucc(u32 a) { return lvl_mk(L_SUCC, a, 0); }
static u32 lmax(u32 a, u32 b) { return lvl_mk(L_MAX, a, b); }
static u32 limax(u32 a, u32 b) { return lvl_mk(L_IMAX, a, b); }
static u32 lparam(u32 n) { return lvl_mk(L_PARAM, n, 0); }

/* structural equality */
static int leqs(u32 a, u32 b) {
  for (;;) {
    if (a == b) return 1;
    const u32 *A = Lv(a), *B = Lv(b);
    if (A[3] != B[3] || A[0] != B[0]) return 0;
    switch (A[0]) {
    case L_ZERO: return 1;
    case L_PARAM: return A[1] == B[1];
    case L_SUCC:
      a = A[1];
      b = B[1];
      continue;
    default:
      if (!leqs(A[1], B[1])) return 0;
      a = A[2];
      b = B[2];
      continue;
    }
  }
}

static int lhasp(u32 l) {
  const u32 *L = Lv(l);
  switch (L[0]) {
  case L_PARAM: return 1;
  case L_ZERO: return 0;
  case L_SUCC: return lhasp(L[1]);
  default: return lhasp(L[1]) || lhasp(L[2]);
  }
}

/* l[ps := us]; ps and us point at {n, items} (names, levels) */
static u32 lsubst(u32 l, const u32 *ps, const u32 *us) {
  const u32 *L = Lv(l);
  switch (L[0]) {
  case L_ZERO: return l;
  case L_SUCC: {
    u32 a = lsubst(L[1], ps, us);
    return a == L[1] ? l : lsucc(a);
  }
  case L_MAX:
  case L_IMAX: {
    u32 a = lsubst(L[1], ps, us), b = lsubst(L[2], ps, us);
    return (a == L[1] && b == L[2]) ? l : lvl_mk(L[0], a, b);
  }
  default:
    for (u32 i = 0; i < ps[0]; i++)
      if (ps[1 + i] == L[1]) return us[1 + i];
    return l;
  }
}

/* every parameter of l is one of the names in the list lps */
static int lparams_ok(u32 l, u32 lps) {
  const u32 *L = Lv(l);
  switch (L[0]) {
  case L_ZERO: return 1;
  case L_SUCC: return lparams_ok(L[1], lps);
  case L_MAX:
  case L_IMAX: return lparams_ok(L[1], lps) && lparams_ok(L[2], lps);
  default: {
    const u32 *P = LST(lps);
    for (u32 i = 0; i < P[0]; i++)
      if (P[1 + i] == L[1]) return 1;
    return 0;
  }
  }
}

static int lleq(u32 l, u32 r);

static int lis_zero(u32 l) { return lleq(l, 0); }
static int lis_one(u32 l) { return Lv(l)[0] == L_SUCC && lis_zero(Lv(l)[1]); }
static int lis_nonzero(u32 l) { return lleq(lsucc(0), l); }
static int lnever_zero(u32 l) {
  const u32 *L = Lv(l);
  switch (L[0]) {
  case L_SUCC: return 1;
  case L_MAX: return lnever_zero(L[1]) || lnever_zero(L[2]);
  case L_IMAX: return lnever_zero(L[2]);
  default: return 0;
  }
}

static u32 lcombining(u32 l, u32 r) {
  const u32 *A = Lv(l), *B = Lv(r);
  if (A[0] == L_ZERO) return r;
  if (B[0] == L_ZERO) return l;
  if (A[0] == L_SUCC && B[0] == L_SUCC) return lsucc(lcombining(A[1], B[1]));
  return lmax(l, r);
}

static u32 lsimp(u32 l) {
  const u32 *L = Lv(l);
  switch (L[0]) {
  case L_ZERO:
  case L_PARAM: return l;
  case L_SUCC: return lsucc(lsimp(L[1]));
  case L_MAX: {
    u32 a = lsimp(L[1]), b = lsimp(L[2]);
    return lcombining(a, b);
  }
  default: {
    u32 a = lsimp(L[1]), b = lsimp(L[2]);
    if (lis_zero(a) || lis_one(a)) return b;
    u32 bk = Lv(b)[0];
    if (bk == L_ZERO) return b;
    if (bk == L_SUCC) return lcombining(a, b);
    return limax(a, b);
  }
  }
}

static int lleq_core(u32 l, u32 r, int diff);

static int lleq_cases(u32 p, u32 l, u32 r, int diff) {
  u32 ps[2] = {1, Lv(p)[1]}, z[2] = {1, 0}, s[2] = {1, lsucc(p)};
  return lleq_core(lsimp(lsubst(l, ps, z)), lsimp(lsubst(r, ps, z)), diff) &&
         lleq_core(lsimp(lsubst(l, ps, s)), lsimp(lsubst(r, ps, s)), diff);
}

/* nanoda's decision procedure: l + (-diff) <= r, arms in nanoda's order */
static int lleq_core(u32 l, u32 r, int diff) {
  const u32 *L = Lv(l), *R = Lv(r);
  u32 a = L[0], b = R[0];
  if (a == L_ZERO && diff >= 0) return 1;
  if (b == L_ZERO && diff < 0) return 0;
  if (a == L_PARAM && b == L_PARAM) return L[1] == R[1] && diff >= 0;
  if (a == L_PARAM && b == L_ZERO) return 0;
  if (a == L_ZERO && b == L_PARAM) return diff >= 0;
  if (a == L_SUCC) return lleq_core(L[1], r, diff - 1);
  if (b == L_SUCC) return lleq_core(l, R[1], diff + 1);
  if (a == L_MAX) return lleq_core(L[1], r, diff) && lleq_core(L[2], r, diff);
  if ((a == L_PARAM || a == L_ZERO) && b == L_MAX) return lleq_core(l, R[1], diff) || lleq_core(l, R[2], diff);
  if (a == L_IMAX && b == L_IMAX && diff >= 0 && leqs(L[1], R[1]) && leqs(L[2], R[2])) return 1;
  if (a == L_IMAX && Lv(L[2])[0] == L_PARAM) return lleq_cases(L[2], l, r, diff);
  if (b == L_IMAX && Lv(R[2])[0] == L_PARAM) return lleq_cases(R[2], l, r, diff);
  if (a == L_IMAX) {
    const u32 *Y = Lv(L[2]);
    if (Y[0] == L_IMAX) return lleq_core(lmax(limax(L[1], Y[2]), limax(Y[1], Y[2])), r, diff);
    if (Y[0] == L_MAX) return lleq_core(lsimp(lmax(limax(L[1], Y[1]), limax(L[1], Y[2]))), r, diff);
  }
  if (b == L_IMAX) {
    const u32 *Y = Lv(R[2]);
    if (Y[0] == L_IMAX) return lleq_core(l, lmax(limax(R[1], Y[2]), limax(Y[1], Y[2])), diff);
    if (Y[0] == L_MAX) return lleq_core(l, lsimp(lmax(limax(R[1], Y[1]), limax(R[1], Y[2]))), diff);
  }
  reject("level", NONE);
}

static int lleq(u32 l, u32 r) { return lleq_core(lsimp(l), lsimp(r), 0); }
static int leq_antisymm(u32 l, u32 r) { return leqs(l, r) || (lleq(l, r) && lleq(r, l)); }

/* ================================================================== lists */

static u32 list_hc(u32 n, const u32 *items) {
  u32 h = mix(0x15u, n);
  for (u32 i = 0; i < n; i++) h = mix(h, items[i]);
  u32 *s = &K.lshc[h & K.lsmask];
  if (*s != NONE && (*s & ~ABIT) >= (u32)(K.ab - K.m) && (*s & ~ABIT) + n + 1 <= (u32)(K.ab - K.m) + K.abn) {
    const u32 *L = LST(*s);
    if (L[0] == n) {
      u32 i = 0;
      while (i < n && L[1 + i] == items[i]) i++;
      if (i == n) return *s;
    }
  }
  u32 *p = abal(n + 1);
  p[0] = n;
  for (u32 i = 0; i < n; i++) p[1 + i] = items[i];
  *s = aref(p);
  return *s;
}

static int list_has(u32 lst, u32 x) {
  const u32 *L = LST(lst);
  for (u32 i = 0; i < L[0]; i++)
    if (L[1 + i] == x) return 1;
  return 0;
}

static int lvls_eqs(u32 a, u32 b) {
  if (a == b) return 1;
  const u32 *A = LST(a), *B = LST(b);
  if (A[0] != B[0]) return 0;
  for (u32 i = 0; i < A[0]; i++)
    if (!leqs(A[1 + i], B[1 + i])) return 0;
  return 1;
}

/* ================================================================== expressions
 * 6 words: w0 = kind | bi<<4 | has_lparam<<6 | nondep<<7 | has_fvar<<8 | loose_bvar_range<<9,
 * w1..w4 fields, w5 structural hash (ignores binder names, binder info and mdata payloads). */

#define META(k, bi, lp, nd, fv, lb) ((u32)(k) | (u32)(bi) << 4 | (u32)(lp) << 6 | (u32)(nd) << 7 | (u32)(fv) << 8 | (u32)(lb) << 9)

static u32 ex_new(u32 w0, u32 a, u32 b, u32 c, u32 d, u32 h) {
  u32 key = mix(mix(mix(mix(mix(0x5EEDu, w0 & 0xFFu), a), b), c), d);
  u32 *slot = &K.ehc[key & K.ehmask];
  u32 x = *slot;
  if (x != NONE && x >= K.nE && x - K.nE < K.aen) {
    const u32 *X = K.ae + 6 * (x - K.nE);
    if ((X[0] & 0xFFu) == (w0 & 0xFFu) && X[1] == a && X[2] == b && X[3] == c && X[4] == d) return x;
  }
  if (K.aen >= K.aecap) reject("resource", NONE);
  u32 *X = K.ae + 6 * K.aen;
  X[0] = w0;
  X[1] = a;
  X[2] = b;
  X[3] = c;
  X[4] = d;
  X[5] = h;
  x = K.nE + K.aen++;
  *slot = x;
  return x;
}

static inline u32 umax(u32 a, u32 b) { return a > b ? a : b; }

static u32 mk_bvar(u32 i) {
  if (i >= LBR_MAX - 1) reject("resource", NONE);
  return ex_new(META(BVAR, 0, 0, 0, 0, i + 1), i, 0, 0, 0, mix(0x4530u, i));
}
static u32 mk_sort(u32 l) { return ex_new(META(SORT, 0, lhasp(l), 0, 0, 0), l, 0, 0, 0, mix(0x4531u, Lv(l)[3])); }
static u32 mk_const(u32 n, u32 ls) {
  const u32 *L = LST(ls);
  u32 h = mix(0x4532u, n), lp = 0;
  for (u32 i = 0; i < L[0]; i++) {
    h = mix(h, Lv(L[1 + i])[3]);
    lp |= (u32)lhasp(L[1 + i]);
  }
  return ex_new(META(CONST, 0, lp, 0, 0, 0), n, ls, L[0], 0, h);
}
static u32 mk_app(u32 f, u32 a) {
  const u32 *F = E(f), *A = E(a);
  u32 o = F[0] | A[0];
  return ex_new(META(APP, 0, (o >> 6) & 1u, 0, (o >> 8) & 1u, umax(F[0] >> 9, A[0] >> 9)), f, a, 0, 0,
                mix(mix(0x4533u, F[5]), A[5]));
}
static u32 mk_bind(u32 k, u32 nm, u32 bi, u32 t, u32 b) {
  const u32 *T = E(t), *B = E(b);
  u32 o = T[0] | B[0], bl = B[0] >> 9;
  return ex_new(META(k, bi, (o >> 6) & 1u, 0, (o >> 8) & 1u, umax(T[0] >> 9, bl ? bl - 1 : 0)), nm, t, b, 0,
                mix(mix(0x4530u + k, T[5]), B[5]));
}
static u32 mk_let(u32 nm, u32 t, u32 v, u32 b, u32 nd) {
  const u32 *T = E(t), *V = E(v), *B = E(b);
  u32 o = T[0] | V[0] | B[0], bl = B[0] >> 9;
  return ex_new(META(LET, 0, (o >> 6) & 1u, nd, (o >> 8) & 1u, umax(umax(T[0] >> 9, V[0] >> 9), bl ? bl - 1 : 0)), nm, t,
                v, b, mix(mix(mix(0x4536u, T[5]), V[5]), B[5]));
}
static u32 nat_hash(const u32 *N) {
  u32 h = mix(0x4537u, N[0]);
  for (u32 i = 0; i < N[0]; i++) h = mix(h, N[1 + i]);
  return h;
}
static u32 str_hash(const u32 *S) {
  u32 n = S[0], h = mix(0x4538u, n);
  for (u32 i = 0; 4 * i < n; i++) {
    u32 w = S[1 + i], rem = n - 4 * i;
    if (rem < 4) w &= (1u << (8 * rem)) - 1u;
    h = mix(h, w);
  }
  return h;
}
static u32 mk_natlit(u32 ref) { return ex_new(META(LITNAT, 0, 0, 0, 0, 0), ref, 0, 0, 0, nat_hash(LST(ref))); }
static u32 mk_strlit(u32 ref) { return ex_new(META(LITSTR, 0, 0, 0, 0, 0), ref, 0, 0, 0, str_hash(LST(ref))); }
static u32 mk_mdata(u32 e, u32 data) {
  const u32 *X = E(e);
  return ex_new((X[0] & ~15u & ~0x30u & ~0x80u) | MDATA, e, data, 0, 0, mix(0x4539u, X[5]));
}
static u32 mk_proj(u32 sn, u32 idx, u32 s) {
  const u32 *S = E(s);
  return ex_new((S[0] & ~15u & ~0x30u & ~0x80u) | PROJ, sn, idx, s, 0, mix(mix(mix(0x453Au, sn), idx), S[5]));
}
static u32 mk_fvar(u32 nm, u32 bi, u32 ty, u32 val) {
  if (K.aen >= K.aecap) reject("resource", NONE);
  u32 ser = ++K.fvser;
  u32 *X = K.ae + 6 * K.aen;
  X[0] = META(FVAR, bi, 0, 0, 1, 0);
  X[1] = ser;
  X[2] = ty;
  X[3] = val;
  X[4] = nm;
  X[5] = mix(0x453Bu, ser);
  return K.nE + K.aen++;
}
static u32 mk_pi(u32 t, u32 b) { return mk_bind(PI, 0, 0, t, b); }
static u32 mk_const0(u32 n) { return mk_const(n, K.nil); }
static u32 mk_const_l(u32 n, u32 l) {
  u32 it = l;
  return mk_const(n, list_hc(1, &it));
}

/* ------------------------------------------------------------------ application spines */

static u32 app_fn(u32 e) {
  while (ek(e) == APP) e = E(e)[1];
  return e;
}
static u32 app_nargs(u32 e) {
  u32 n = 0;
  while (ek(e) == APP) {
    e = E(e)[1];
    n++;
  }
  return n;
}
/* push the arguments of e (first argument first) and return its head */
static u32 push_args(u32 e) {
  u32 n = app_nargs(e), base = K.sp;
  if (n > K.stkcap - K.sp) reject("resource", NONE);
  K.sp += n;
  for (u32 i = n; i-- > 0;) {
    K.stk[base + i] = E(e)[2];
    e = E(e)[1];
  }
  return e;
}
static u32 mk_apps(u32 f, u32 n, const u32 *a) {
  for (u32 i = 0; i < n; i++) f = mk_app(f, a[i]);
  return f;
}
static int is_const_n(u32 e, u32 n) { return n != NONE && ek(e) == CONST && E(e)[1] == n; }
static int is_const0(u32 e, u32 n) { return is_const_n(e, n) && E(e)[3] == 0; }

/* ================================================================== traversals
 * Each top-level traversal takes a fresh epoch for its memo entries, so a DAG is walked once per
 * (node, binder offset). Only subterms that can change are entered (loose bvars, fvars, lparams). */

static u32 lift_go(u32 e, u32 s, u32 d, u32 ep) {
  const u32 *X = E(e);
  if ((X[0] >> 9) <= s) return e;
  u32 k = X[0] & 15u, r;
  if (k == BVAR) return mk_bvar(X[1] + d);
  if (mget(ep, e, s, &r)) return r;
  switch (k) {
  case APP: r = mk_app(lift_go(X[1], s, d, ep), lift_go(X[2], s, d, ep)); break;
  case LAM:
  case PI: r = mk_bind(k, X[1], (X[0] >> 4) & 3u, lift_go(X[2], s, d, ep), lift_go(X[3], s + 1, d, ep)); break;
  case LET:
    r = mk_let(X[1], lift_go(X[2], s, d, ep), lift_go(X[3], s, d, ep), lift_go(X[4], s + 1, d, ep), (X[0] >> 7) & 1u);
    break;
  case MDATA: r = mk_mdata(lift_go(X[1], s, d, ep), X[2]); break;
  case PROJ: r = mk_proj(X[1], X[2], lift_go(X[3], s, d, ep)); break;
  default: r = e;
  }
  mput(ep, e, s, r);
  return r;
}
static u32 lift(u32 e, u32 d) {
  if (!d || !lbr(e)) return e;
  return lift_go(e, 0, d, new_epoch());
}

/* bvar (off+i) := s[n-1-i] for i < n (the last substituend is the innermost binder) */
static u32 inst_go(u32 e, u32 off, u32 n, const u32 *s, u32 ep) {
  const u32 *X = E(e);
  if ((X[0] >> 9) <= off) return e;
  u32 k = X[0] & 15u, r;
  if (k == BVAR) {
    u32 i = X[1] - off;
    return i < n ? lift(s[n - 1 - i], off) : mk_bvar(X[1] - n);
  }
  if (mget(ep, e, off, &r)) return r;
  switch (k) {
  case APP: r = mk_app(inst_go(X[1], off, n, s, ep), inst_go(X[2], off, n, s, ep)); break;
  case LAM:
  case PI: r = mk_bind(k, X[1], (X[0] >> 4) & 3u, inst_go(X[2], off, n, s, ep), inst_go(X[3], off + 1, n, s, ep)); break;
  case LET:
    r = mk_let(X[1], inst_go(X[2], off, n, s, ep), inst_go(X[3], off, n, s, ep), inst_go(X[4], off + 1, n, s, ep),
               (X[0] >> 7) & 1u);
    break;
  case MDATA: r = mk_mdata(inst_go(X[1], off, n, s, ep), X[2]); break;
  case PROJ: r = mk_proj(X[1], X[2], inst_go(X[3], off, n, s, ep)); break;
  default: r = e;
  }
  mput(ep, e, off, r);
  return r;
}
static u32 inst_rev(u32 e, u32 n, const u32 *s) {
  if (!n || !lbr(e)) return e;
  return inst_go(e, 0, n, s, new_epoch());
}
static u32 inst1(u32 e, u32 v) { return inst_rev(e, 1, &v); }

/* fvar fv[j] := bvar (off + n - 1 - j) */
static u32 abst_go(u32 e, u32 off, u32 n, const u32 *fv, u32 ep) {
  const u32 *X = E(e);
  if (!((X[0] >> 8) & 1u)) return e;
  u32 k = X[0] & 15u, r;
  if (k == FVAR) {
    for (u32 j = n; j-- > 0;)
      if (fv[j] == e) return mk_bvar(off + n - 1 - j);
    return e;
  }
  if (mget(ep, e, off, &r)) return r;
  switch (k) {
  case APP: r = mk_app(abst_go(X[1], off, n, fv, ep), abst_go(X[2], off, n, fv, ep)); break;
  case LAM:
  case PI: r = mk_bind(k, X[1], (X[0] >> 4) & 3u, abst_go(X[2], off, n, fv, ep), abst_go(X[3], off + 1, n, fv, ep)); break;
  case LET:
    r = mk_let(X[1], abst_go(X[2], off, n, fv, ep), abst_go(X[3], off, n, fv, ep), abst_go(X[4], off + 1, n, fv, ep),
               (X[0] >> 7) & 1u);
    break;
  case MDATA: r = mk_mdata(abst_go(X[1], off, n, fv, ep), X[2]); break;
  case PROJ: r = mk_proj(X[1], X[2], abst_go(X[3], off, n, fv, ep)); break;
  default: r = e;
  }
  mput(ep, e, off, r);
  return r;
}
static u32 abstr(u32 e, u32 n, const u32 *fv) {
  if (!n || !hasfv(e)) return e;
  return abst_go(e, 0, n, fv, new_epoch());
}

/* telescope over fvars: k = PI or LAM */
static u32 mk_binds(u32 k, u32 n, const u32 *fv, u32 body) {
  u32 r = abstr(body, n, fv);
  for (u32 j = n; j-- > 0;) {
    const u32 *F = E(fv[j]);
    r = mk_bind(k, F[4], (F[0] >> 4) & 3u, abstr(F[2], j, fv), r);
  }
  return r;
}

static u32 ilp_go(u32 e, const u32 *ps, const u32 *us, u32 ep) {
  const u32 *X = E(e);
  if (!((X[0] >> 6) & 1u)) return e;
  u32 k = X[0] & 15u, r;
  if (mget(ep, e, 0, &r)) return r;
  switch (k) {
  case SORT: r = mk_sort(lsubst(X[1], ps, us)); break;
  case CONST: {
    const u32 *L = LST(X[2]);
    u32 n = L[0], base = K.sp2;
    for (u32 i = 0; i < n; i++) spush2(lsubst(L[1 + i], ps, us));
    r = mk_const(X[1], list_hc(n, K.stk2 + base));
    K.sp2 = base;
    break;
  }
  case APP: r = mk_app(ilp_go(X[1], ps, us, ep), ilp_go(X[2], ps, us, ep)); break;
  case LAM:
  case PI: r = mk_bind(k, X[1], (X[0] >> 4) & 3u, ilp_go(X[2], ps, us, ep), ilp_go(X[3], ps, us, ep)); break;
  case LET:
    r = mk_let(X[1], ilp_go(X[2], ps, us, ep), ilp_go(X[3], ps, us, ep), ilp_go(X[4], ps, us, ep), (X[0] >> 7) & 1u);
    break;
  case MDATA: r = mk_mdata(ilp_go(X[1], ps, us, ep), X[2]); break;
  case PROJ: r = mk_proj(X[1], X[2], ilp_go(X[3], ps, us, ep)); break;
  default: r = e;
  }
  mput(ep, e, 0, r);
  return r;
}
/* e[lps := ls]; the caller has checked that the lists have the same length */
static u32 inst_lps(u32 e, u32 lps, u32 ls) {
  if (!haslp(e)) return e;
  const u32 *P = LST(lps), *U = LST(ls);
  if (!P[0]) return e;
  return ilp_go(e, P, U, new_epoch());
}

/* does e mention a constant named by one of names[0..n)? */
static int find_const_go(u32 e, const u32 *names, u32 n, u32 ep) {
  const u32 *X = E(e);
  u32 k = X[0] & 15u, r;
  if (k == CONST) {
    for (u32 i = 0; i < n; i++)
      if (names[i] == X[1]) return 1;
    return 0;
  }
  if (k == BVAR || k == SORT || k == LITNAT || k == LITSTR || k == FVAR) return 0;
  if (mget(ep, e, 0x7FFFFFFFu, &r)) return (int)r;
  switch (k) {
  case APP: r = (u32)(find_const_go(X[1], names, n, ep) || find_const_go(X[2], names, n, ep)); break;
  case LAM:
  case PI: r = (u32)(find_const_go(X[2], names, n, ep) || find_const_go(X[3], names, n, ep)); break;
  case LET:
    r = (u32)(find_const_go(X[2], names, n, ep) || find_const_go(X[3], names, n, ep) || find_const_go(X[4], names, n, ep));
    break;
  case MDATA: r = (u32)find_const_go(X[1], names, n, ep); break;
  case PROJ: r = (u32)find_const_go(X[3], names, n, ep); break;
  default: r = 0;
  }
  mput(ep, e, 0x7FFFFFFFu, r);
  return (int)r;
}
static int find_const(u32 e, const u32 *names, u32 n) { return n && find_const_go(e, names, n, new_epoch()); }

/* ================================================================== alpha equivalence */

static int lits_eq(u32 a, u32 b) {
  const u32 *A = LST(a), *B = LST(b);
  u32 n = A[0];
  if (n != B[0]) return 0;
  for (u32 i = 0; 4 * i < n; i++) {
    u32 x = A[1 + i], y = B[1 + i], rem = n - 4 * i;
    if (rem < 4) {
      u32 msk = (1u << (8 * rem)) - 1u;
      x &= msk;
      y &= msk;
    }
    if (x != y) return 0;
  }
  return 1;
}
static int nats_eq(u32 a, u32 b) {
  const u32 *A = LST(a), *B = LST(b);
  if (A[0] != B[0]) return 0;
  for (u32 i = 0; i < A[0]; i++)
    if (A[1 + i] != B[1 + i]) return 0;
  return 1;
}

static int alpha_eq(u32 a, u32 b) {
  for (;;) {
    if (a == b) return 1;
    const u32 *A = E(a), *B = E(b);
    if (A[5] != B[5] || ((A[0] ^ B[0]) & 0xFFFFFF0Fu & ~0x80u)) return 0;
    u32 k = A[0] & 15u;
    switch (k) {
    case BVAR: return A[1] == B[1];
    case SORT: return leqs(A[1], B[1]);
    case CONST: return A[1] == B[1] && lvls_eqs(A[2], B[2]);
    case LITNAT: return nats_eq(A[1], B[1]);
    case LITSTR: return lits_eq(A[1], B[1]);
    case FVAR: return 0;
    default: break;
    }
    u32 lo = a < b ? a : b, hi = a < b ? b : a;
    if (cget(C_ALPHA, lo, hi, 0)) return 1;
    int r;
    switch (k) {
    case APP: r = alpha_eq(A[2], B[2]) && alpha_eq(A[1], B[1]); break;
    case LAM:
    case PI: r = alpha_eq(A[2], B[2]) && alpha_eq(A[3], B[3]); break;
    case LET: r = alpha_eq(A[2], B[2]) && alpha_eq(A[3], B[3]) && alpha_eq(A[4], B[4]); break;
    case MDATA: r = lits_eq(A[2], B[2]) && alpha_eq(A[1], B[1]); break;
    case PROJ: r = A[1] == B[1] && A[2] == B[2] && alpha_eq(A[3], B[3]); break;
    default: r = 0;
    }
    if (r) cput(C_ALPHA, lo, hi, 1);
    return r;
  }
}

/* ================================================================== natural numbers
 * {n, limbs...}: little-endian 32-bit limbs, canonical (no high zero limb). No libgcc division. */

static u32 *nat_alloc(u32 n) {
  u32 *p = abal(n + 1);
  p[0] = n;
  lk_zero(p + 1, n);
  return p;
}
static void nat_norm(u32 *p) {
  while (p[0] && !p[p[0]]) p[0]--;
}
static int nat_cmp(const u32 *a, const u32 *b) {
  if (a[0] != b[0]) return a[0] < b[0] ? -1 : 1;
  for (u32 i = a[0]; i-- > 0;)
    if (a[1 + i] != b[1 + i]) return a[1 + i] < b[1 + i] ? -1 : 1;
  return 0;
}
static u32 *nat_small(u32 v) {
  u32 *p = nat_alloc(1);
  p[1] = v;
  nat_norm(p);
  return p;
}
static u32 *nat_add(const u32 *a, const u32 *b) {
  u32 n = umax(a[0], b[0]) + 1;
  u32 *r = nat_alloc(n);
  u64 c = 0;
  for (u32 i = 0; i < n; i++) {
    c += (u64)(i < a[0] ? a[1 + i] : 0) + (u64)(i < b[0] ? b[1 + i] : 0);
    r[1 + i] = (u32)c;
    c >>= 32;
  }
  nat_norm(r);
  return r;
}
static u32 *nat_sub(const u32 *a, const u32 *b) {
  if (nat_cmp(a, b) <= 0) return nat_alloc(0);
  u32 *r = nat_alloc(a[0]);
  u32 br = 0;
  for (u32 i = 0; i < a[0]; i++) {
    u64 x = (u64)a[1 + i], y = (u64)(i < b[0] ? b[1 + i] : 0) + br;
    br = x < y;
    r[1 + i] = (u32)(x - y);
  }
  nat_norm(r);
  return r;
}
static u32 *nat_mul(const u32 *a, const u32 *b) {
  if (!a[0] || !b[0]) return nat_alloc(0);
  u32 *r = nat_alloc(a[0] + b[0]);
  for (u32 i = 0; i < a[0]; i++) {
    u64 c = 0;
    for (u32 j = 0; j < b[0]; j++) {
      c += (u64)a[1 + i] * b[1 + j] + r[1 + i + j];
      r[1 + i + j] = (u32)c;
      c >>= 32;
    }
    r[1 + i + b[0]] = (u32)c;
  }
  nat_norm(r);
  return r;
}
static u32 nat_bits(const u32 *a) {
  if (!a[0]) return 0;
  u32 t = a[a[0]], b = 0;
  while (t) {
    b++;
    t >>= 1;
  }
  return 32 * (a[0] - 1) + b;
}
/* q = a / b, r = a % b by shift-subtract (b != 0) */
static void nat_divmod(const u32 *a, const u32 *b, u32 **q, u32 **r) {
  u32 nb = nat_bits(a);
  u32 *Q = nat_alloc(a[0]), *R = nat_alloc(b[0] + 1);
  R[0] = 0;
  for (u32 i = nb; i-- > 0;) {
    /* R = 2R + bit */
    u32 c = (a[1 + i / 32] >> (i % 32)) & 1u, n = R[0];
    for (u32 j = 0; j < n; j++) {
      u32 hi = R[1 + j] >> 31;
      R[1 + j] = R[1 + j] << 1 | c;
      c = hi;
    }
    if (c) R[1 + n++] = c;
    R[0] = n;
    if (nat_cmp(R, b) >= 0) {
      u32 br = 0;
      for (u32 j = 0; j < R[0]; j++) {
        u64 x = (u64)R[1 + j], y = (u64)(j < b[0] ? b[1 + j] : 0) + br;
        br = x < y;
        R[1 + j] = (u32)(x - y);
      }
      nat_norm(R);
      Q[1 + i / 32] |= 1u << (i % 32);
    }
  }
  nat_norm(Q);
  if (q) *q = Q;
  if (r) *r = R;
}
static u32 *nat_gcd(const u32 *a, const u32 *b) {
  while (b[0]) {
    u32 *r;
    nat_divmod(a, b, 0, &r);
    a = b;
    b = r;
  }
  u32 *g = nat_alloc(a[0]);
  for (u32 i = 0; i < a[0]; i++) g[1 + i] = a[1 + i];
  return g;
}
static u32 *nat_bitop(const u32 *a, const u32 *b, int op) {
  u32 n = umax(a[0], b[0]);
  u32 *r = nat_alloc(n);
  for (u32 i = 0; i < n; i++) {
    u32 x = i < a[0] ? a[1 + i] : 0, y = i < b[0] ? b[1 + i] : 0;
    r[1 + i] = op == 0 ? (x & y) : op == 1 ? (x | y) : (x ^ y);
  }
  nat_norm(r);
  return r;
}
static u32 *nat_shl(const u32 *a, u32 s) {
  if (!a[0]) return nat_alloc(0);
  u32 w = s / 32, b = s % 32;
  u32 *r = nat_alloc(a[0] + w + 1);
  for (u32 i = 0; i < a[0]; i++) {
    r[1 + i + w] |= a[1 + i] << b;
    if (b) r[1 + i + w + 1] |= a[1 + i] >> (32 - b);
  }
  nat_norm(r);
  return r;
}
static u32 *nat_shr(const u32 *a, u32 s) {
  u32 w = s / 32, b = s % 32;
  if (w >= a[0]) return nat_alloc(0);
  u32 *r = nat_alloc(a[0] - w);
  for (u32 i = 0; i + w < a[0]; i++) {
    u32 lo = a[1 + i + w] >> b;
    u32 hi = (b && i + w + 1 < a[0]) ? a[1 + i + w + 1] << (32 - b) : 0;
    r[1 + i] = lo | hi;
  }
  nat_norm(r);
  return r;
}
static u32 *nat_pow(const u32 *a, u32 e) {
  u32 *r = nat_small(1);
  const u32 *b = a;
  while (e) {
    if (e & 1u) r = nat_mul(r, b);
    e >>= 1;
    if (e) b = nat_mul(b, b);
  }
  return r;
}
/* value fits in a u32 */
static int nat_u32(const u32 *a, u32 *v) {
  if (a[0] > 1) return 0;
  *v = a[0] ? a[1] : 0;
  return 1;
}

/* ================================================================== utf-8 */

/* decode one code point at s[*i] (bytes n); returns NONE on invalid input */
static u32 utf8_next(const u8 *s, u32 n, u32 *i) {
  u32 c = s[*i], len, cp;
  if (c < 0x80) {
    (*i)++;
    return c;
  }
  if ((c & 0xE0) == 0xC0) {
    len = 2;
    cp = c & 0x1F;
  } else if ((c & 0xF0) == 0xE0) {
    len = 3;
    cp = c & 0x0F;
  } else if ((c & 0xF8) == 0xF0) {
    len = 4;
    cp = c & 0x07;
  } else
    return NONE;
  if (*i + len > n) return NONE;
  for (u32 j = 1; j < len; j++) {
    u32 d = s[*i + j];
    if ((d & 0xC0) != 0x80) return NONE;
    cp = cp << 6 | (d & 0x3F);
  }
  if ((len == 2 && cp < 0x80) || (len == 3 && cp < 0x800) || (len == 4 && (cp < 0x10000 || cp > 0x10FFFF)) ||
      (cp >= 0xD800 && cp <= 0xDFFF))
    return NONE;
  *i += len;
  return cp;
}

/* ================================================================== names */

static int name_str_eq(u32 n, const char *s, u32 len) {
  const u32 *N = Nm(n);
  if (N[0] != 1) return 0;
  const u32 *S = LST(N[2]);
  if (S[0] != len) return 0;
  const u8 *b = (const u8 *)(S + 1);
  for (u32 i = 0; i < len; i++)
    if (b[i] != (u8)s[i]) return 0;
  return 1;
}

static u32 bytes_hash(const u8 *b, u32 n) {
  u32 h = mix(0x5E7u, n);
  for (u32 i = 0; i < n; i++) h = mix(h, b[i]);
  return h;
}
static u32 name_key(u32 kind, u32 pre, u32 payload_hash) { return mix(mix(kind * 0x9E37u, pre), payload_hash); }

/* the name with this prefix and string component, or NONE */
static u32 name_find(u32 pre, const char *s, u32 len) {
  u32 h = name_key(1, pre, bytes_hash((const u8 *)s, len));
  for (u32 i = h & K.nhmask;; i = (i + 1) & K.nhmask) {
    u32 x = K.nht[i];
    if (x == NONE) return NONE;
    if (Nm(x)[1] == pre && name_str_eq(x, s, len)) return x;
  }
}
static u32 name_find_num(u32 pre, u32 v) {
  u32 h = name_key(2, pre, v);
  for (u32 i = h & K.nhmask;; i = (i + 1) & K.nhmask) {
    u32 x = K.nht[i];
    if (x == NONE) return NONE;
    const u32 *N = Nm(x);
    if (N[0] == 2 && N[1] == pre && N[2] == v) return x;
  }
}
/* dotted lookup: "Nat.add" */
static u32 name_path(const char *s) {
  u32 n = 0;
  while (*s) {
    u32 len = 0;
    while (s[len] && s[len] != '.') len++;
    n = name_find(n, s, len);
    if (n == NONE) return NONE;
    s += len;
    if (*s) s++;
  }
  return n;
}

static u32 fresh_name(void) {
  if (K.ann >= AUXN) reject("resource", NONE);
  u32 *N = K.an + 3 * K.ann;
  N[0] = 3;
  N[1] = 0;
  N[2] = K.ann;
  return K.nN + K.ann++;
}

static void put_name(u32 n) {
  u32 comps[96];
  u32 k = 0;
  while (n && k < 96) {
    comps[k++] = n;
    n = Nm(n)[1];
  }
  if (!k) out_s("[anonymous]");
  for (u32 i = k; i-- > 0;) {
    const u32 *N = Nm(comps[i]);
    if (N[0] == 1) {
      const u32 *S = LST(N[2]);
      const u8 *b = (const u8 *)(S + 1);
      for (u32 j = 0; j < S[0]; j++) lk_putc(b[j]);
    } else if (N[0] == 2) {
      out_u(N[2]);
    } else {
      out_s("_aux");
      out_u(N[2]);
    }
    if (i) lk_putc('.');
  }
}
